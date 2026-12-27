#!/bin/sh
set -eu
python -m PyInstaller --clean --noconfirm --onefile --name fahimos \
  --collect-all textual --collect-submodules rich._unicode_data --collect-all reportlab --collect-submodules cryptography \
  --collect-data fahimos fahimos/__main__.py
dist/fahimos doctor
