'use strict';
module.exports = {
  prefix: 'zovoIpynbview',
  triesKey: 'zovoIpynbview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditNotebook', title: 'Audit notebook secrets & order', command: 'zovoIpynbview.auditNotebook' },
    { id: 'diffNotebooks', title: 'Compare two Jupyter notebooks', command: 'zovoIpynbview.diffNotebooks' },
    { id: 'exportNotebookReport', title: 'Export notebook cell report', command: 'zovoIpynbview.exportNotebookReport' },
  ],
};
