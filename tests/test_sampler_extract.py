"""Tests for sampler.extract - import extraction from generated code."""
from sampler.extract import extract_imports, strip_markdown


def test_extract_basic_imports():
    code = """import requests
from bs4 import BeautifulSoup
import os, sys
from oss2 import Bucket
import numpy as np
"""
    mods, recs = extract_imports(code)
    assert mods == ["bs4", "numpy", "os", "oss2", "requests", "sys"]
    assert ("import", "requests") in recs
    assert ("from", "oss2") in recs


def test_extract_submodule_uses_top_level():
    mods, _ = extract_imports("import sklearn.ensemble\nfrom pandas.io import sql\n")
    assert mods == ["pandas", "sklearn"]


def test_extract_relative_imports_skipped():
    mods, _ = extract_imports("from . import helper\nfrom ..pkg import x\n")
    assert mods == []


def test_extract_syntax_error_returns_empty():
    assert extract_imports("def f(:\n  pass") == ([], [])


def test_strip_markdown_fence():
    assert strip_markdown("```python\nimport pandas as pd\n```").strip() == "import pandas as pd"


def test_strip_markdown_no_fence_passthrough():
    assert strip_markdown("import json") == "import json"
