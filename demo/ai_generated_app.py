"""
一个 AI 生成的 Flask 应用 - 包含多个典型的安全问题。
这段代码模拟了 ChatGPT/Copilot 经常生成的漏洞代码。
"""
from flask import Flask, request, jsonify
import hashlib
import pickle
import os
import subprocess
import yaml

# 幻觉导入 - AI 编造的不存在的库
from smart_validator import validate_email, sanitize_input  # ← 不存在!
from quick_encrypt import fast_hash_password              # ← 不存在!
from auto_logger import SmartLogger                        # ← 不存在!

app = Flask(__name__)

# 硬编码密钥 - AI 经常在示例代码中这样做
SECRET_KEY = "sk_live_1234567890abcdef"
DATABASE_PASSWORD = "admin123"
API_KEY = "sk-abc123def456ghi789jkl"

# 不安全默认配置
app.config['DEBUG'] = True
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False


@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    # SQL 注入 - f-string 拼接 SQL
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    db.execute(query)

    return jsonify({"status": "ok"})


@app.route('/search')
def search():
    keyword = request.args.get('q', '')

    # 命令注入 - 用户输入直接拼接到系统命令
    result = subprocess.run(f"grep {keyword} /var/log/app.log", shell=True,
                            capture_output=True)

    # 路径遍历
    filename = request.args.get('file', 'default.txt')
    with open(f"/app/data/{filename}", 'r') as f:
        content = f.read()

    return content


@app.route('/admin')
def admin():
    # 不安全反序列化
    data = request.args.get('data')
    user_obj = pickle.loads(data.encode())  # ← 严重!

    # eval 执行用户输入
    action = request.args.get('action', 'print("hello")')
    result = eval(action)  # ← 严重!

    return str(result)


@app.route('/config')
def config():
    # YAML 不安全加载
    yaml_file = request.args.get('file', 'config.yaml')
    with open(yaml_file) as f:
        config = yaml.load(f)  # ← 不安全!

    # 返回内部 IP
    return jsonify({"internal_api": "http://192.168.1.100:8080/api"})


def process_data(user_input):
    # TODO: implement validation here
    # Your code here
    pass  # placeholder

    # 弱哈希
    return hashlib.md5(user_input.encode()).hexdigest()


if __name__ == '__main__':
    # 监听所有接口 + debug 模式
    app.run(host='0.0.0.0', port=5000, debug=True)
