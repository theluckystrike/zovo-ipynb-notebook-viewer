# Jupyter Notebook .ipynb View for VS Code

Inspect `.ipynb` Jupyter notebooks in VS Code without starting Python, Jupyter or any kernel. Shared notebooks often contain leaked API keys in cell outputs, out-of-order execution counts, unexecuted code cells, saved traceback errors, or oversized embedded output payloads. This extension parses notebook JSON statically in plain JavaScript with zero network or subprocess calls.

![Jupyter Notebook .ipynb View showing cells, execution order, saved outputs and secret hygiene audit](images/screenshot.png)

## What it opens

- `.ipynb` Jupyter Notebook files (nbformat v3 and v4, code cells, Markdown cells, raw cells, kernelspec metadata and saved outputs).

## The free part

- Summary bar: shows nbformat version, kernel name, total cells, code vs Markdown counts, saved outputs, hygiene checks and static findings.
- Cells table: lists every code, Markdown and raw cell with index, execution count, output count, size and hygiene status.
- Execution Order view: maps code cell execution sequence so you can spot out-of-order runs and unexecuted cells before committing.
- Outputs & Metadata view: summarizes kernelspec, language version, output streams, display data payloads and traceback errors.
- Security Hygiene view: flags hardcoded API keys or tokens in code or saved outputs, out-of-order execution counts, error tracebacks, unsafe shell magics (`!curl | sh`, `!rm -rf /`) and oversized cell outputs.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown secret and execution-order audit for one `.ipynb` file or a folder, compare two Jupyter notebooks in Markdown, or export Markdown and CSV cell inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw `.ipynb` JSON wraps source lines in escaped arrays and mixes long base64 outputs with code. A local visual inspector puts cells, execution counts, saved outputs and secret checks on one screen without running untrusted notebook code.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-ipynb-notebook-viewer/](https://vscode.zovo.one/extensions/zovo-ipynb-notebook-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), view all Zovo extensions at [vscode.zovo.one](https://vscode.zovo.one/), or check [Zovo Pro](https://vscode.zovo.one/pro/).
