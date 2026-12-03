<h1 align="center">Psyduck — Web Security Assessment Prototype</h1>

<p align="center">A Python/Tkinter desktop prototype for reviewing web security signals and presenting findings in a graphical report.</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=flat-square" />
  <img alt="Tkinter" src="https://img.shields.io/badge/Tkinter-334155?style=flat-square" />
  <img alt="Security research" src="https://img.shields.io/badge/Security%20research-475569?style=flat-square" />
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/License-Apache%202.0-64748b?style=flat-square" /></a>
</p>

## Overview

Psyduck is an experimental desktop web security assessment project. Its single-file Python implementation combines a graphical interface, network and web inspection routines, and report presentation.

## Project highlights

- Tkinter-based interface with progress and results views
- Inspection of web, TLS and domain-related security signals
- Findings and summary reporting
- Background processing to keep assessment work separate from the UI event loop
- Report export functionality

## Source structure

| Path | Purpose |
| --- | --- |
| [urloppener.py](urloppener.py) | Desktop interface, assessment routines and report generation |
| [LICENSE](LICENSE) | Apache 2.0 license |

## Responsible use and limitations

Use only in a controlled environment or on systems for which you have explicit authorization. This experimental project is not an independently validated security audit tool. Findings require manual verification, and a reported score does not establish that a system is secure.

The source uses Python 3, Tkinter and third-party networking and parsing libraries. No pinned dependency manifest or automated test suite is included in the current repository.

## License

See [LICENSE](LICENSE) for the Apache 2.0 license.
