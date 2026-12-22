import { auditVault } from './audit';
import { compareExports, type CompareOptions } from './diff';
import { parseBitwardenJson } from './parser';
import type { ComparisonResult, ParsedExport, VaultAudit } from './types';

export type WorkerRequest =
  | { id: number; type: 'analyze_single'; text: string; fileName: string }
  | {
      id: number;
      type: 'compare';
      textA: string;
      fileNameA: string;
      textB: string;
      fileNameB: string;
      options?: CompareOptions;
    };

export type WorkerResponse =
  | { id: number; ok: true; kind: 'single'; parsed: ParsedExport; audit: VaultAudit }
  | {
      id: number;
      ok: true;
      kind: 'compare';
      parsedA: ParsedExport;
      parsedB: ParsedExport;
      auditB: VaultAudit;
      comparison: ComparisonResult;
    }
  | { id: number; ok: false; code: string; message: string };

self.addEventListener('message', async (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data;
  try {
    if (msg.type === 'analyze_single') {
      const res = parseBitwardenJson(msg.text, msg.fileName);
      if (!res.ok) {
        self.postMessage({ id: msg.id, ok: false, code: res.code, message: res.message } satisfies WorkerResponse);
        return;
      }
      const audit = await auditVault(res.data);
      self.postMessage({ id: msg.id, ok: true, kind: 'single', parsed: res.data, audit } satisfies WorkerResponse);
      return;
    }

    if (msg.type === 'compare') {
      const resA = parseBitwardenJson(msg.textA, msg.fileNameA);
      if (!resA.ok) {
        self.postMessage({
          id: msg.id,
          ok: false,
          code: resA.code,
          message: `Baseline file (${msg.fileNameA}): ${resA.message}`,
        } satisfies WorkerResponse);
        return;
      }
      const resB = parseBitwardenJson(msg.textB, msg.fileNameB);
      if (!resB.ok) {
        self.postMessage({
          id: msg.id,
          ok: false,
          code: resB.code,
          message: `Compare file (${msg.fileNameB}): ${resB.message}`,
        } satisfies WorkerResponse);
        return;
      }
      const comparison = compareExports(resA.data, resB.data, msg.options);
      const newerParsed = comparison.autoSwapped ? resA.data : resB.data;
      const auditB = await auditVault(newerParsed);
      self.postMessage({
        id: msg.id,
        ok: true,
        kind: 'compare',
        parsedA: comparison.autoSwapped ? resB.data : resA.data,
        parsedB: newerParsed,
        auditB,
        comparison,
      } satisfies WorkerResponse);
    }
  } catch (err) {
    self.postMessage({
      id: msg.id,
      ok: false,
      code: 'worker_error',
      message: err instanceof Error ? err.message : String(err),
    } satisfies WorkerResponse);
  }
});
