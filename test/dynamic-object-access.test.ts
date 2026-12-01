import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import ts from 'typescript';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeProgram, type GateDiagnostic } from '../src/analyzer.js';
import { defaultPolicy } from '../src/policy.js';

const temporaryDirectories: string[] = [];

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) fs.rmSync(directory, { recursive: true, force: true });
});

describe('UBGSEC0003 dynamic object access', () => {
  it('allows required-key checks over a hardcoded literal key list', () => {
    // This key traversal is constrained to a source-defined allowlist, so it cannot introduce attacker-chosen object keys.
    const source: string = `type CallObject = { [key: string]: unknown };
export function isCallObject(callObject: CallObject): boolean {
  const requiredKeys: readonly string[] = ['module', 'classOrInterface', 'object', 'singleton', 'calltype', 'call', 'parameters', 'return-type'];
  if (!requiredKeys.every((key: string) => key in callObject)) return false;
  return true;
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGSEC0003')).toEqual([]);
  });
});

function diagnosticsFor(source: string): readonly GateDiagnostic[] {
  const directory: string = fs.mkdtempSync(path.join(os.tmpdir(), 'buildgates-dynamic-object-access-'));
  temporaryDirectories.push(directory);
  const fileName: string = path.join(directory, 'test-flow.ts');
  fs.writeFileSync(fileName, source, 'utf8');
  const program: ts.Program = ts.createProgram([fileName], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true,
  });
  return analyzeProgram(program, defaultPolicy);
}
