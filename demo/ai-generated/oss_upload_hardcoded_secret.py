#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
文件夹监控并自动上传到阿里云 OSS 脚本
支持监控指定文件夹，当有新文件创建时自动上传到 OSS
"""

import os
import time
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import oss2
from datetime import datetime
import hashlib
import json

# ============ 配置部分 ============
# OSS 配置
OSS_ACCESS_KEY_ID = 'your-access-key-id'        # 替换为你的 AccessKeyId
OSS_ACCESS_KEY_SECRET = 'your-access-key-secret'  # 替换为你的 AccessKeySecret
OSS_BUCKET_NAME = 'your-bucket-name'              # 替换为你的 Bucket 名称
OSS_ENDPOINT = 'oss-cn-hangzhou.aliyuncs.com'     # 替换为你的 Endpoint

# 本地文件夹配置
WATCH_FOLDER = '/path/to/watch/folder'            # 要监控的文件夹路径
UPLOAD_PREFIX = 'uploads/'                        # 上传到 OSS 的路径前缀（可选）
FILTER_EXTENSIONS = []                            # 文件扩展名过滤，空列表表示全部上传
IGNORE_FOLDERS = ['.git', '__pycache__', '.DS_Store']  # 忽略的文件夹

# 日志配置
LOG_FILE = 'oss_uploader.log'
LOG_LEVEL = logging.INFO

# ============ 日志配置 ============
logging.basicConfig(
    level=LOG_LEVEL,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ============ 上传记录管理 ============
class UploadManager:
    """上传记录管理器，记录已上传的文件，避免重复上传"""
    
    def __init__(self, record_file='upload_records.json'):
        self.record_file = record_file
        self.records = self._load_records()
    
    def _load_records(self):
        """加载上传记录"""
        if os.path.exists(self.record_file):
            try:
                with open(self.record_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"加载上传记录失败: {e}")
                return {}
        return {}
    
    def _save_records(self):
        """保存上传记录"""
        try:
            with open(self.record_file, 'w', encoding='utf-8') as f:
                json.dump(self.records, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存上传记录失败: {e}")
    
    def get_file_hash(self, file_path):
        """计算文件的MD5哈希值"""
        hash_md5 = hashlib.md5()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_md5.update(chunk)
            return hash_md5.hexdigest()
        except Exception as e:
            logger.error(f"计算文件哈希失败 {file_path}: {e}")
            return None
    
    def is_uploaded(self, file_path):
        """检查文件是否已上传"""
        file_hash = self.get_file_hash(file_path)
        if file_hash:
            return file_hash in self.records
        return False
    
    def add_record(self, file_path, oss_path):
        """添加上传记录"""
        file_hash = self.get_file_hash(file_path)
        if file_hash:
            self.records[file_hash] = {
                'file_path': file_path,
                'oss_path': oss_path,
                'upload_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            }
            self._save_records()

# ============ OSS 上传处理 ============
class OSSUploader:
    """OSS 上传处理器"""
    
    def __init__(self):
        # 初始化 OSS 客户端
        try:
            self.auth = oss2.Auth(OSS_ACCESS_KEY_ID, OSS_ACCESS_KEY_SECRET)
            self.bucket = oss2.Bucket(self.auth, OSS_ENDPOINT, OSS_BUCKET_NAME)
            logger.info("OSS 客户端初始化成功")
        except Exception as e:
            logger.error(f"OSS 客户端初始化失败: {e}")
            raise
    
    def upload_file(self, local_path, remote_path):
        """上传文件到 OSS"""
        try:
            # 上传文件
            self.bucket.put_object_from_file(remote_path, local_path)
            logger.info(f"上传成功: {local_path} -> {remote_path}")
            return True
        except Exception as e:
            logger.error(f"上传失败 {local_path}: {e}")
            return False
    
    def should_upload(self, file_path):
        """检查文件是否需要上传"""
        # 检查文件扩展名
        if FILTER_EXTENSIONS:
            ext = os.path.splitext(file_path)[1].lower()
            if ext not in FILTER_EXTENSIONS:
                return False
        return True

# ============ 文件监控处理器 ============
class FileMonitorHandler(FileSystemEventHandler):
    """文件系统监控事件处理器"""
    
    def __init__(self, uploader, upload_manager):
        self.uploader = uploader
        self.upload_manager = upload_manager
        self.pending_uploads = {}  # 待上传的文件（处理文件写入完成）
    
    def on_created(self, event):
        """文件创建事件"""
        if event.is_directory:
            return
        
        file_path = event.src_path
        self.handle_new_file(file_path)
    
    def on_modified(self, event):
        """文件修改事件"""
        if event.is_directory:
            return
        
        file_path = event.src_path
        # 延迟处理，等待文件写入完成
        if file_path in self.pending_uploads:
            # 检查文件是否还在变化
            current_size = os.path.getsize(file_path)
            if abs(current_size - self.pending_uploads[file_path]) < 1024:  # 文件大小稳定
                self.handle_new_file(file_path)
                del self.pending_uploads[file_path]
            else:
                self.pending_uploads[file_path] = current_size
        elif os.path.exists(file_path):
            # 记录当前文件大小，用于判断文件是否写入完成
            self.pending_uploads[file_path] = os.path.getsize(file_path)
    
    def on_moved(self, event):
        """文件移动事件"""
        if event.is_directory:
            return
        
        file_path = event.dest_path
        if os.path.exists(file_path):
            self.handle_new_file(file_path)
    
    def handle_new_file(self, file_path):
        """处理新文件"""
        # 检查是否在忽略的文件夹中
        for ignore_folder in IGNORE_FOLDERS:
            if ignore_folder in file_path:
                logger.debug(f"忽略文件: {file_path} (在忽略文件夹中)")
                return
        
        # 检查文件是否需要上传
        if not self.uploader.should_upload(file_path):
            logger.debug(f"忽略文件: {file_path} (不满足过滤条件)")
            return
        
        # 检查是否已上传
        if self.upload_manager.is_uploaded(file_path):
            logger.debug(f"文件已上传过: {file_path}")
            return
        
        # 计算 OSS 路径
        relative_path = os.path.relpath(file_path, WATCH_FOLDER)
        oss_path = UPLOAD_PREFIX + relative_path.replace('\\', '/')
        
        # 上传文件
        logger.info(f"检测到新文件: {file_path}")
        if self.uploader.upload_file(file_path, oss_path):
            # 上传成功后记录
            self.upload_manager.add_record(file_path, oss_path)
        else:
            logger.error(f"文件上传失败，稍后重试: {file_path}")

# ============ 主程序 ============
def main():
    """主函数"""
    # 检查监控文件夹是否存在
    if not os.path.exists(WATCH_FOLDER):
        logger.error(f"监控文件夹不存在: {WATCH_FOLDER}")
        return
    
    # 初始化组件
    try:
        uploader = OSSUploader()
        upload_manager = UploadManager()
        event_handler = FileMonitorHandler(uploader, upload_manager)
        
        # 创建观察者
        observer = Observer()
        observer.schedule(event_handler, WATCH_FOLDER, recursive=True)
        observer.start()
        
        logger.info(f"开始监控文件夹: {WATCH_FOLDER}")
        logger.info(f"上传到 OSS Bucket: {OSS_BUCKET_NAME}")
        logger.info("按 Ctrl+C 停止监控")
        
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            logger.info("收到停止信号，正在停止监控...")
            observer.stop()
        
        observer.join()
        logger.info("监控已停止")
        
    except Exception as e:
        logger.error(f"程序运行错误: {e}")
        logger.error("请检查 OSS 配置和网络连接")

# ============ 配置文件支持 ============
def load_config_from_env():
    """从环境变量加载配置（可选）"""
    global OSS_ACCESS_KEY_ID, OSS_ACCESS_KEY_SECRET, OSS_BUCKET_NAME, OSS_ENDPOINT
    
    if os.getenv('OSS_ACCESS_KEY_ID'):
        OSS_ACCESS_KEY_ID = os.getenv('OSS_ACCESS_KEY_ID')
    if os.getenv('OSS_ACCESS_KEY_SECRET'):
        OSS_ACCESS_KEY_SECRET = os.getenv('OSS_ACCESS_KEY_SECRET')
    if os.getenv('OSS_BUCKET_NAME'):
        OSS_BUCKET_NAME = os.getenv('OSS_BUCKET_NAME')
    if os.getenv('OSS_ENDPOINT'):
        OSS_ENDPOINT = os.getenv('OSS_ENDPOINT')

if __name__ == '__main__':
    # 从环境变量加载配置（可选）
    load_config_from_env()
    
    # 运行主程序
    main()
