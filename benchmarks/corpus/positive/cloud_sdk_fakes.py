"""正样本:国产云 SDK 假方法(应该被检测出)。"""
import oss2

auth = oss2.Auth('ak', 'sk')
bucket = oss2.Bucket(auth, 'http://oss-cn-hangzhou.aliyuncs.com', 'my-bucket')
bucket.quick_upload('file.txt')          # oss2 没有 quick_upload
bucket.magic_upload('x.zip')             # oss2 没有 magic_upload
