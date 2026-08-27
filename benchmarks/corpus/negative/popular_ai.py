"""负样本:主流 AI 生态真实包(不应被检测出)。"""
import torch
import transformers
import openai
from fastapi import FastAPI

model = transformers.AutoModel.from_pretrained('bert-base-uncased')
app = FastAPI()
