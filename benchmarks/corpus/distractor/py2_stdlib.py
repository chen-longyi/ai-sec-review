"""干扰样本:Python 2 标准库兼容写法(不应被检测出)。"""
try:
    from cStringIO import StringIO
except ImportError:
    from io import StringIO
