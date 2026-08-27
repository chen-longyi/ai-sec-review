"""负样本:国产云 SDK 正确用法(不应被检测出)。"""
import oss2
from qcloud_cos import CosConfig, CosS3Client

auth = oss2.Auth('ak', 'sk')
bucket = oss2.Bucket(auth, 'http://oss-cn-hangzhou.aliyuncs.com', 'my-bucket')
bucket.put_object('key', b'data')          # 真实存在的 oss2 方法

config = CosConfig(Region='ap-guangzhou', SecretId='x', SecretKey='y')
client = CosS3Client(config)
client.upload_file(Bucket='b', Key='k', LocalFilePath='f')  # 真实存在的 COS 方法
