#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""兼容入口: `python cprsa.py` 支持全部 CLI 子命令与无参交互菜单 (实现在 cprsa/cli.py).

安装为库后也可直接使用:  pip install -e . && cprsa
"""
import sys
from cprsa.cli import main

if __name__ == "__main__":
    sys.exit(main())
