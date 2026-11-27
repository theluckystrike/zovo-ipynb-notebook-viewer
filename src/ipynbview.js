'use strict';
// Offline parser and execution-order / secret hygiene auditor for Jupyter .ipynb notebooks.

function joinLines(v) {
  if (Array.isArray(v)) return v.map((x) => String(x)).join('');
  if (typeof v === 'string') return v;
  return '';
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const SECRET_RE = /(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xoxb-[0-9A-Za-z-]{20,}|Bearer\s+[A-Za-z0-9._-]{20,}|(api[_-]?key|password|secret[_-]?token)\s*=\s*["'][^"'\s]{10,}["'])/i;
const SHELL_MAGIC_RE = /(^|\n)\s*!(curl\s+[^|\n]+\|\s*(sh|bash)|wget\s+[^|\n]+\|\s*(sh|bash)|rm\s+-rf\s+\/)/i;

function extractOutputText(outputs) {
  if (!Array.isArray(outputs)) return { text: '', bytes: 0, types: [], errors: [] };
  const parts = [];
  const types = [];
  const errors = [];
  let bytes = 0;
  for (const out of outputs) {
    if (!out || typeof out !== 'object') continue;
    const t = String(out.output_type || 'unknown');
    types.push(t);
    if (t === 'stream') {
      const s = joinLines(out.text);
      bytes += Buffer.byteLength(s, 'utf8');
      parts.push(s);
    } else if (t === 'execute_result' || t === 'display_data') {
      const data = out.data && typeof out.data === 'object' ? out.data : {};
      for (const [mime, val] of Object.entries(data)) {
        const s = joinLines(val);
        bytes += Buffer.byteLength(s, 'utf8');
        if (mime.startsWith('text/')) parts.push(s);
      }
    } else if (t === 'error') {
      const ename = String(out.ename || 'Error');
      const evalue = String(out.evalue || '');
      const tb = Array.isArray(out.traceback) ? out.traceback.join('\n') : '';
      bytes += Buffer.byteLength(`${ename}: ${evalue}\n${tb}`, 'utf8');
      errors.push(`${ename}: ${evalue}`.trim());
      parts.push(`${ename}: ${evalue}`);
    }
  }
  return { text: parts.join('\n'), bytes, types, errors };
}

function parseNotebook(input, fileName = 'notebook.ipynb') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  let nb;
  try {
    nb = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid .ipynb JSON: ${e.message}`);
  }
  if (!nb || typeof nb !== 'object') throw new Error('Notebook root must be a JSON object.');

  const nbformat = nb.nbformat != null ? `${nb.nbformat}.${nb.nbformat_minor != null ? nb.nbformat_minor : 0}` : 'unknown';
  const metaObj = nb.metadata && typeof nb.metadata === 'object' ? nb.metadata : {};
  const kernel = (metaObj.kernelspec && (metaObj.kernelspec.display_name || metaObj.kernelspec.name)) || 'unknown';
  const lang = (metaObj.language_info && metaObj.language_info.name) || 'unknown';
  const langVer = (metaObj.language_info && metaObj.language_info.version) || '';

  const rawCells = Array.isArray(nb.cells)
    ? nb.cells
    : (Array.isArray(nb.worksheets) && nb.worksheets[0] && Array.isArray(nb.worksheets[0].cells) ? nb.worksheets[0].cells : []);

  const rows = [];
  const execItems = [];
  const outputItems = [];
  const hygieneItems = [];
  const findings = [];
  let rowIndex = 0;

  let codeCount = 0;
  let mdCount = 0;
  let rawCount = 0;
  let totalOutputs = 0;
  let prevExec = null;

  function addFinding(severity, category, rule, line, target, message) {
    const f = { severity, category, rule, line, target, message };
    findings.push(f);
    hygieneItems.push({ line, target, check: rule, status: severity, detail: message });
    return f;
  }

  outputItems.push({ line: 1, subject: 'nbformat', kind: 'metadata', setting: nbformat, detail: `Kernel: ${kernel}${langVer ? ` (${lang} ${langVer})` : ` (${lang})`}` });

  rawCells.forEach((cell, idx) => {
    const cellNum = idx + 1;
    const cellType = String((cell && cell.cell_type) || 'unknown');
    if (cellType === 'code') codeCount += 1;
    else if (cellType === 'markdown') mdCount += 1;
    else rawCount += 1;

    const source = joinLines(cell && (cell.source != null ? cell.source : cell.input));
    const sourceLines = source ? source.replace(/\r\n/g, '\n').split('\n').length : 0;
    const firstLine = (source.split(/\r?\n/).find((l) => l.trim()) || '(empty cell)').trim().slice(0, 72);
    const execCount = cell && cell.execution_count != null ? Number(cell.execution_count) : null;
    const outputs = Array.isArray(cell && cell.outputs) ? cell.outputs : [];
    totalOutputs += outputs.length;
    const outInfo = extractOutputText(outputs);
    const cellLabel = `Cell ${cellNum} (${cellType})`;

    const localFindings = [];
    if (SECRET_RE.test(source)) {
      localFindings.push(addFinding('error', 'secrets', 'ipynb-secret-in-source', cellNum, cellLabel, 'Code or Markdown cell source contains a hardcoded API key, token or password literal.'));
    }
    if (outInfo.text && SECRET_RE.test(outInfo.text)) {
      localFindings.push(addFinding('error', 'secrets', 'ipynb-secret-in-output', cellNum, cellLabel, 'Saved cell output contains a leaked API key, bearer token or credential.'));
    }
    if (cellType === 'code' && SHELL_MAGIC_RE.test(source)) {
      localFindings.push(addFinding('error', 'shell-safety', 'ipynb-shell-magic-risk', cellNum, cellLabel, 'Code cell uses an unsafe shell magic command (pipe-to-shell or rm -rf /).'));
    }
    if (cellType === 'code') {
      if (execCount != null && Number.isFinite(execCount)) {
        const orderStatus = prevExec != null && execCount <= prevExec ? 'out-of-order' : 'sequential';
        execItems.push({
          line: cellNum,
          source: cellLabel,
          relation: `In [${execCount}]`,
          target: orderStatus,
          detail: firstLine,
        });
        if (prevExec != null && execCount <= prevExec) {
          localFindings.push(addFinding('warning', 'reproducibility', 'ipynb-out-of-order-exec', cellNum, cellLabel, `Cell execution_count (${execCount}) is out of order after previous cell (${prevExec}).`));
        }
        prevExec = execCount;
      } else if (source.trim()) {
        execItems.push({
          line: cellNum,
          source: cellLabel,
          relation: 'In [ ]',
          target: 'unexecuted',
          detail: firstLine,
        });
        localFindings.push(addFinding('warning', 'reproducibility', 'ipynb-unexecuted-code', cellNum, cellLabel, 'Non-empty code cell has not been executed (execution_count is null).'));
      }
    }
    if (outInfo.errors.length > 0) {
      localFindings.push(addFinding('error', 'execution', 'ipynb-error-output', cellNum, cellLabel, `Cell contains saved error traceback: ${outInfo.errors[0].slice(0, 120)}`));
    }
    if (outInfo.bytes > 50 * 1024) {
      localFindings.push(addFinding('warning', 'bloat', 'ipynb-large-output', cellNum, cellLabel, `Saved cell output is ${(outInfo.bytes / 1024).toFixed(1)} KB (>50 KB), bloating Git diffs.`));
    }

    if (outputs.length > 0) {
      outputItems.push({
        line: cellNum,
        subject: cellLabel,
        kind: outInfo.types.join(', '),
        setting: `${outputs.length} output(s) · ${(outInfo.bytes / 1024).toFixed(1)} KB`,
        detail: outInfo.errors.length ? outInfo.errors[0].slice(0, 120) : outInfo.text.replace(/\s+/g, ' ').trim().slice(0, 120),
      });
    }

    const errorCount = localFindings.filter((f) => f.severity === 'error').length;
    const warningCount = localFindings.filter((f) => f.severity === 'warning').length;

    rows.push({
      index: rowIndex++,
      line: cellNum,
      name: firstLine,
      scope: cellType === 'code' ? (execCount != null ? `In [${execCount}]` : 'In [ ]') : cellType,
      kind: cellType,
      value: `${sourceLines}L · ${outputs.length} out`,
      security: errorCount ? 'high-risk' : (warningCount ? 'review' : 'ok'),
      badge: cellType,
      risk: errorCount ? `${errorCount} error(s)` : (warningCount ? `${warningCount} warning(s)` : 'clean'),
      errorCount,
      warningCount,
      raw: source + (outInfo.text ? `\n\n--- Saved Output ---\n${outInfo.text.slice(0, 1200)}` : ''),
      findings: localFindings,
      attrs: [
        { key: 'Cell Index', value: String(cellNum) },
        { key: 'Cell Type', value: cellType },
        { key: 'Execution Count', value: execCount != null ? String(execCount) : 'null' },
        { key: 'Source Lines', value: String(sourceLines) },
        { key: 'Outputs', value: `${outputs.length} (${(outInfo.bytes / 1024).toFixed(1)} KB)` },
      ],
    });
  });

  if (hygieneItems.length === 0) {
    hygieneItems.push({ line: 1, target: fileName, check: 'baseline-hygiene', status: 'ok', detail: 'No secret leaks, out-of-order cells, error outputs or oversized payloads found.' });
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format: `nbformat ${nbformat}`, kernel, lang, fileName },
    totalLines: text.replace(/\r\n/g, '\n').split('\n').length,
    rows,
    execItems,
    outputItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      codeCount,
      mdCount,
      rawCount,
      totalOutputs,
      execCount: execItems.length,
      outputItemCount: outputItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Jupyter Notebook Secret & Execution-Order Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  let totalCells = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
    totalCells += e.parsed.stats.rowCount;
  }
  lines.push(`- Notebooks audited: ${entries.length}`);
  lines.push(`- Total cells: ${totalCells}`);
  lines.push(`- Errors: ${totalErrors}`);
  lines.push(`- Warnings: ${totalWarnings}`, '');

  for (const e of entries) {
    const p = e.parsed;
    lines.push(`## ${e.fileName} (${p.meta.format}, kernel: ${p.meta.kernel})`, '');
    lines.push(`- Cells: ${p.stats.rowCount} (${p.stats.codeCount} code, ${p.stats.mdCount} markdown) | Outputs: ${p.stats.totalOutputs} | Errors: ${p.stats.findingErrors} | Warnings: ${p.stats.findingWarnings}`, '');
    if (p.findings.length) {
      lines.push('| Severity | Rule | Cell | Target | Finding |');
      lines.push('| --- | --- | ---: | --- | --- |');
      for (const f of p.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
      lines.push('');
    } else {
      lines.push('No static hygiene findings.', '');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const lines = [
    '# Jupyter Notebook Diff',
    '',
    `| Metric | ${leftName} | ${rightName} | Delta |`,
    '| --- | ---: | ---: | ---: |',
    `| Format | ${leftParsed.meta.format} | ${rightParsed.meta.format} | - |`,
    `| Kernel | ${leftParsed.meta.kernel} | ${rightParsed.meta.kernel} | - |`,
    `| Total Cells | ${leftParsed.stats.rowCount} | ${rightParsed.stats.rowCount} | ${rightParsed.stats.rowCount - leftParsed.stats.rowCount} |`,
    `| Code Cells | ${leftParsed.stats.codeCount} | ${rightParsed.stats.codeCount} | ${rightParsed.stats.codeCount - leftParsed.stats.codeCount} |`,
    `| Markdown Cells | ${leftParsed.stats.mdCount} | ${rightParsed.stats.mdCount} | ${rightParsed.stats.mdCount - leftParsed.stats.mdCount} |`,
    `| Saved Outputs | ${leftParsed.stats.totalOutputs} | ${rightParsed.stats.totalOutputs} | ${rightParsed.stats.totalOutputs - leftParsed.stats.totalOutputs} |`,
    `| Errors | ${leftParsed.stats.findingErrors} | ${rightParsed.stats.findingErrors} | ${rightParsed.stats.findingErrors - leftParsed.stats.findingErrors} |`,
    `| Warnings | ${leftParsed.stats.findingWarnings} | ${rightParsed.stats.findingWarnings} | ${rightParsed.stats.findingWarnings - leftParsed.stats.findingWarnings} |`,
    '',
  ];
  return lines.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = 'cell,kind,preview,execution,size_outputs,security,risk';
  const body = parsed.rows.map((r) => [r.line, r.kind, r.name, r.scope, r.value, r.security, r.risk].map(csvCell).join(','));
  return [header, ...body].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Jupyter Notebook Cell Report: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Kernel: ${parsed.meta.kernel}`,
    `- Cells: ${parsed.stats.rowCount} (${parsed.stats.codeCount} code, ${parsed.stats.mdCount} markdown)`,
    `- Saved Outputs: ${parsed.stats.totalOutputs}`,
    `- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`,
    '',
    '| Cell | Type | Execution | Lines & Outputs | Preview | Risk |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.kind} | ${r.scope} | ${r.value} | ${r.name.replace(/\|/g, '\\|')} | ${r.risk} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseNotebook,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
