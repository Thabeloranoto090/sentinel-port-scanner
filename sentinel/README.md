# Sentinel

Sentinel is a modular Python network scanner intended for undergraduate cybersecurity portfolios.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python main.py 192.168.1.1 --ports 1-1024 --timeout 0.5 --threads 100
python main.py 192.168.1.0/24 --subnet --ports 22,80
```

## Architecture

- main.py: CLI entry point
- scanner.py: core scanning workflow
- ports.py: known services mapping
- banners.py: banner grabbing
- utils.py: logging and export helpers
- tests/: regression tests
