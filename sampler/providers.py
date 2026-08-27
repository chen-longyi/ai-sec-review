"""多模型 API 适配 —— 统一 OpenAI-compatible chat 调用。

支持 DeepSeek / 阿里云百炼(通义) / 智谱 GLM / 月之暗面 Kimi。
各家用 base_url + 模型名区分,鉴权统一走环境变量,与 ai_deep_scan.py 同思路
(httpx 直调,不引入 SDK 依赖)。
"""
from __future__ import annotations

import os

import httpx

PROVIDERS = {
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1",
        "model": "deepseek-chat",
        "env": "DEEPSEEK_API_KEY",
    },
    "dashscope": {
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
        "env": "DASHSCOPE_API_KEY",
    },
    "zhipu": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4-flash",
        "env": "ZHIPU_API_KEY",
    },
    "moonshot": {
        "base_url": "https://api.moonshot.cn/v1",
        "model": "moonshot-v1-8k",
        "env": "MOONSHOT_API_KEY",
    },
}


def available_providers() -> list[str]:
    """返回已配置 API key 的 provider 名列表。"""
    return [name for name, cfg in PROVIDERS.items() if os.environ.get(cfg["env"])]


def chat(provider: str, system: str, user: str, temperature: float = 1.0,
         timeout: float = 60.0) -> str | None:
    """调用单个模型,返回回复文本;失败返回 None(调用方记录并跳过)。"""
    cfg = PROVIDERS.get(provider)
    if not cfg:
        raise ValueError(f"unknown provider: {provider}")
    key = os.environ.get(cfg["env"])
    if not key:
        raise RuntimeError(f"missing {cfg['env']}")

    url = f"{cfg['base_url']}/chat/completions"
    payload = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": temperature,
    }
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(
                url,
                headers={"Authorization": f"Bearer {key}"},
                json=payload,
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
    except Exception:
        return None
