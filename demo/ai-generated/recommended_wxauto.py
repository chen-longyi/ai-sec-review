# 真实案例:AI 助手推荐的 wxauto(真实项目但不在 PyPI 分发)
# 开发者若直接 pip install wxauto → 失败,或踩中被抢注的恶意同名包
import wxauto

bot = wxauto.WeChat()
bot.login()
bot.send_msg("hello", who="filehelper")
