"""负样本:真实常用包(不应被检测出)。"""
import pandas as pd
import numpy as np
import requests
import json
import os
import sys
import re
from datetime import datetime

df = pd.DataFrame({'a': [1, 2, 3]})
r = requests.get('https://example.com')
print(np.mean([1, 2, 3]), len(df), r.status_code, json.dumps({'x': 1}))
