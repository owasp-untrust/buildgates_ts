import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import ts from 'typescript';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeProgram, type GateDiagnostic } from '../src/analyzer.js';
import { defaultPolicy, parseCleanCodePolicy } from '../src/policy.js';

const temporaryDirectories: string[] = [];

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) fs.rmSync(directory, { recursive: true, force: true });
});

describe('UBG036 module-level functions', () => {
  it('rejects local multiline arrows that do not use lexical this', () => {
    const source: string = `function convertAll(): number {
  const convert: (value: number) => number = (value: number) => {
    const adjusted: number = value + 1;
    return adjusted;
  };
  return convert(1);
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toHaveLength(1);
  });

  it('allows local multiline arrows that need lexical this', () => {
    const source: string = `class Counter {
  public readonly value: number = 2;
  public getNext(): number {
    const next: () => number = () => {
      const current: Counter = this;
      return current.value + 1;
    };
    return next();
  }
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toEqual([]);
  });

  it('does not mistake this in a nested regular function for lexical arrow this', () => {
    const source: string = `function build(): number {
  const calculate: () => number = () => {
    function read(this: { value: number }): number {
      return this.value;
    }
    return read.call({ value: 1 });
  };
  return calculate();
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toHaveLength(1);
  });

  it('allows module-level arrows and local arrows no longer than two lines', () => {
    const source: string = `const topLevel: (value: number) => number = (value: number) => {
  const adjusted: number = value + 1;
  return adjusted;
};
function local(): number {
  const short: (value: number) => number = (value: number) => value + 1;
  return short(1);
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toEqual([]);
  });

  it('allows a strongly justified local arrow and rejects a too-short exception', () => {
    const reason: string = 'This callback must stay local because the third-party lifecycle API requires this exact lexical closure and cannot accept an extracted function without breaking the supported integration contract.';
    const allowedSource: string = `function allowed(): number {
// UNTRUST-ALLOW-LOCAL-ARROW: ${reason}
  const calculate: () => number = () => {
    const value: number = 1;
    return value;
  };
  return calculate();
}`;
    const rejectedSource: string = `function rejected(): number {
// UNTRUST-ALLOW-LOCAL-ARROW: Needs to stay here.
  const calculate: () => number = () => {
    const value: number = 1;
    return value;
  };
  return calculate();
}`;

    expect(diagnosticsFor(allowedSource).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toEqual([]);
    expect(diagnosticsFor(rejectedSource).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toHaveLength(1);
  });

  it('defaults the clean-code rule to on, validates the setting, and supports disabling it', () => {
    expect(defaultPolicy.requireModuleLevelFunctions).toBe(true);
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireModuleLevelFunctions).toBe(true);
    expect(parseCleanCodePolicy('{"requireModuleLevelFunctions":false}', defaultPolicy).requireModuleLevelFunctions).toBe(false);
    expect(() => parseCleanCodePolicy('{"requireModuleLevelFunctions":"false"}', defaultPolicy)).toThrow();

    const source: string = `function convertAll(): number {
  const convert: (value: number) => number = (value: number) => {
    const adjusted: number = value + 1;
    return adjusted;
  };
  return convert(1);
}`;
    const disabledPolicy = parseCleanCodePolicy('{"requireModuleLevelFunctions":false}', defaultPolicy);
    expect(diagnosticsFor(source, disabledPolicy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBG036')).toEqual([]);
  });
});

function diagnosticsFor(source: string, policy = defaultPolicy): readonly GateDiagnostic[] {
  const directory: string = fs.mkdtempSync(path.join(os.tmpdir(), 'buildgates-local-arrow-'));
  temporaryDirectories.push(directory);
  const fileName: string = path.join(directory, 'sample.ts');
  fs.writeFileSync(fileName, source, 'utf8');
  const program: ts.Program = ts.createProgram([fileName], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true,
  });
  return analyzeProgram(program, policy);
}
