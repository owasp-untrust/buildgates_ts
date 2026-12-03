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

describe('UBGCC0018 module-level functions', () => {
  it('rejects local multiline arrows that do not use lexical this', () => {
    const source: string = `// This local helper has no closure dependency, so extracting it makes the reusable behavior explicit.
function convertAll(): number {
  const convert: (value: number) => number = (value: number) => {
    const adjusted: number = value + 1;
    const result: number = adjusted;
    return result;
  };
  return convert(1);
}`;

    const findings: readonly GateDiagnostic[] = diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018');
    expect(findings).toHaveLength(1);
    expect(findings[0]!.message).toContain('Only use the escape hatch if you determine there is no way to extract the code to a module-level function.');
    expect(findings[0]!.message).toContain('the comment must comply with the escape-hatch comment requirements');
  });

  it('allows local multiline arrows that need lexical this', () => {
    const source: string = `// Extracting this callback would change its lexical this binding, so keeping it local is necessary.
class Counter {
  public readonly value: number = 2;
  public getNext(): number {
    const next: () => number = () => {
      const current: Counter = this;
      return current.value + 1;
    };
    return next();
  }
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
  });

  it('uses the configured default maximum of four lines for ordinary local arrows', () => {
    const fourLineSource: string = `// Four source lines is the default allowance so small local callbacks need not be extracted.
function convert(): number {
  const calculate = (): number => {
    const value: number = 1;
    return value;
  };
  return calculate();
}`;
    const fiveLineSource: string = `// A fifth line exceeds the default ordinary callback limit and should trigger extraction guidance.
function convert(): number {
  const calculate = (): number => {
    const first: number = 1;
    const second: number = 2;
    return first + second;
  };
  return calculate();
}`;

    expect(defaultPolicy.maxLocalArrowLines).toBe(4);
    expect(diagnosticsFor(fourLineSource).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
    expect(diagnosticsFor(fiveLineSource).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
  });

  it('allows the short onDidChangeValue callback within the general four-line limit', () => {
    const source: string = `// This three-line callback is below the general four-line allowance, even when the separate event-listener allowance is configured lower.
declare namespace vscode { interface Disposable {} }
interface InputBox { value: string; onDidChangeValue(callback: () => void): vscode.Disposable }
declare const inputBox: InputBox;
declare const connectionUrl: string;
const preventEditing: vscode.Disposable = inputBox.onDidChangeValue(() => {
  inputBox.value = connectionUrl;
});`;
    const policy = parseCleanCodePolicy('{"maxLocalArrowLines":4,"maxEventListenerArrowLines":2}', defaultPolicy);

    expect(diagnosticsFor(source, policy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
  });

  it('flags HTTP fixture callbacks longer than seven lines', () => {
    const source: string = `// The server listen callback and Promise executor each exceed seven lines, so neither is allowed by the configured line limit.
declare namespace http {
  interface Response { writeHead(status: number, headers: object): void; end(body: string): void }
  interface Server { once(event: string, callback: (error: Error) => void): void; listen(port: number, host: string, callback: () => void): void; address(): { port: number } | string | null }
  function createServer(callback: (request: unknown, response: Response) => void): Server;
}
async function startHttpFixture(): Promise<{ server: http.Server; url: string; origin: string }> {
  const server: http.Server = http.createServer((_request, response) => {
    response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    response.end("<!doctype html><html><body><p>CodAIgram DNS rebinding test</p></body></html>");
  });
  const fixturePort: number = await new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address: ReturnType<http.Server["address"]> = server.address();
      if (!address || typeof address === "string") {
        reject(new Error("HTTP fixture did not receive a TCP port."));
        return;
      }
      resolve(address.port);
    });
  });
  const origin: string = \`http://127.0.0.1:\${fixturePort}\`;
  return { server, origin, url: \`\${origin}/\` };
}`;
    const policy = parseCleanCodePolicy('{"maxLocalArrowLines":7,"maxEventListenerArrowLines":7}', defaultPolicy);

    const findings: readonly GateDiagnostic[] = diagnosticsFor(source, policy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018');
    expect(findings).toHaveLength(2);
  });

  it('allows up to seven lines for event callbacks whose method name begins with the on event prefix', () => {
    const source: string = `// Event listener callbacks conventionally use onXxx method names and may need a little more body than ordinary local arrows.
listeners.on(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  const fourth: number = 4;
  return first + second + third + fourth;
});
listeners.onDidChange(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  const fourth: number = 4;
  return first + second + third + fourth;
});
listeners.one(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  const fourth: number = 4;
  return first + second + third + fourth;
});
listeners.onto(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  const fourth: number = 4;
  return first + second + third + fourth;
});
listeners.onion(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  const fourth: number = 4;
  return first + second + third + fourth;
});
listeners.onLong(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  const fourth: number = 4;
  const fifth: number = 5;
  return first + second + third + fourth + fifth;
});`;

    expect(defaultPolicy.maxEventListenerArrowLines).toBe(7);
    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(4);
  });

  it('allows short setTimeout callbacks under the shared event and timer callback limit', () => {
    const source: string = `// Timer callbacks use the same seven-line allowance as event listeners, so this callback remains valid even with a two-line ordinary limit.
declare namespace NodeJS { interface Timeout {} }
interface PingSocket { close(): void }
declare const socket: PingSocket;
declare function reject(error: Error): void;
declare function setTimeout(callback: () => void, delay: number): NodeJS.Timeout;
const timeout: NodeJS.Timeout = setTimeout(() => {
  socket.close();
  reject(new Error("Timed out waiting for correlated pongs."));
}, 3_000);`;
    const policy = parseCleanCodePolicy('{"maxLocalArrowLines":2,"maxEventListenerArrowLines":7}', defaultPolicy);

    expect(diagnosticsFor(source, policy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
  });

  it('rejects timer callbacks longer than the shared seven-line event and timer callback limit', () => {
    const source: string = `// Timer callbacks remain subject to extraction guidance when their body exceeds the shared seven-line event-listener allowance.
declare namespace NodeJS { interface Timeout {} }
interface PingSocket { close(): void }
declare const socket: PingSocket;
declare function reject(error: Error): void;
declare function setTimeout(callback: () => void, delay: number): NodeJS.Timeout;
const timeout: NodeJS.Timeout = setTimeout(() => {
  socket.close();
  socket.close();
  socket.close();
  socket.close();
  socket.close();
  socket.close();
  socket.close();
  reject(new Error("Timed out waiting for correlated pongs."));
}, 3_000);`;
    const policy = parseCleanCodePolicy('{"maxLocalArrowLines":2,"maxEventListenerArrowLines":7}', defaultPolicy);

    expect(diagnosticsFor(source, policy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
  });

  it('flags the long assert.rejects callback without conflating it with its missing return annotation', () => {
    const source: string = `// The long callback carries request setup and must be extracted; this test separately checks whether missing return annotations apply to callbacks passed as arguments.
interface Client { promptAi(prompt: string, options: { cwd: string; workFolders: string[]; projectName: string; relatedFile: string; relatedClass: string; relatedMember: string }): Promise<void> }
declare const client: Client;
declare namespace assert { function rejects(action: () => Promise<void>, expected: RegExp): Promise<void> }
async function run(): Promise<void> {
  await assert.rejects(() => client.promptAi("Inspect", {
    cwd: "C:\\workspace",
    workFolders: [""],
    projectName: "mock-project",
    relatedFile: "",
    relatedClass: "",
    relatedMember: ""
  }), /workFolders must be a list of non-empty paths/);
}`;

    const diagnostics: readonly GateDiagnostic[] = diagnosticsFor(source);

    expect(diagnostics.filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
    // The callback's contextual result is Promise<void>, which is a non-void return type and therefore needs an explicit annotation.
    expect(diagnostics.filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0001')).toHaveLength(1);
  });

  it('requires a return annotation on an argument callback whose required return type is non-void', () => {
    const source: string = `// A callback required to return a string is not a void callback; its return type should be explicit even when the callback is passed directly as an argument.
declare function useLabel(callback: () => string): string;
const label: string = useLabel(() => "ready");`;

    const diagnostics: readonly GateDiagnostic[] = diagnosticsFor(source);

    // Non-void callback results need explicit annotations even when TypeScript could infer them from the body.
    expect(diagnostics.filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0001')).toHaveLength(1);
  });

  it('does not require a return annotation on an argument callback whose required return type is void', () => {
    const source: string = `// Void callbacks do not communicate a meaningful result, so requiring a return annotation adds no useful contract information.
declare function useEffect(callback: () => void): void;
useEffect(() => { completeWork(); });`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0001')).toEqual([]);
  });

  it('does not require return annotations on void-returning addEventListener callbacks', () => {
    const source: string = `// DOM WebSocket listener types use broad callback signatures, but these bodies return void; event handlers should not need a redundant return annotation.
declare const socket: WebSocket;
declare const timeout: number;
declare function clearTimeout(timeoutId: number): void;
socket.addEventListener('message', (event) => {
  clearTimeout(timeout);
}, { once: true });
socket.addEventListener('error', () => {
  clearTimeout(timeout);
}, { once: true });`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0001')).toEqual([]);
  });

  it('configures ordinary and event callback line limits independently', () => {
    const source: string = `// The event-specific allowance remains independent from the shorter configured limit for other local arrows.
listeners.onChange(() => {
  const first: number = 1;
  const second: number = 2;
  return first + second;
});
listeners.onClose(() => {
  const first: number = 1;
  const second: number = 2;
  const third: number = 3;
  return first + second + third;
});
function ordinary(): number {
  const calculate = (): number => {
    const first: number = 1;
    const second: number = 2;
    return first + second;
  };
  return calculate();
}`;
    const policy = parseCleanCodePolicy('{"maxLocalArrowLines":3,"maxEventListenerArrowLines":5}', defaultPolicy);

    expect(policy.maxLocalArrowLines).toBe(3);
    expect(policy.maxEventListenerArrowLines).toBe(5);
    expect(diagnosticsFor(source, policy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(2);
  });

  it('rejects invalid configurable callback line limits', () => {
    expect(() => parseCleanCodePolicy('{"maxLocalArrowLines":0}', defaultPolicy)).toThrow();
    expect(() => parseCleanCodePolicy('{"maxLocalArrowLines":3.5}', defaultPolicy)).toThrow();
    expect(() => parseCleanCodePolicy('{"maxEventListenerArrowLines":-1}', defaultPolicy)).toThrow();
    expect(() => parseCleanCodePolicy('{"maxEventListenerArrowLines":"7"}', defaultPolicy)).toThrow();
  });

  it('does not mistake this in a nested regular function for lexical arrow this', () => {
    const source: string = `// The nested regular function owns its own this; it does not justify keeping the enclosing arrow local.
function build(): number {
  const calculate: () => number = () => {
    function read(this: { value: number }): number {
      return this.value;
    }
    return read.call({ value: 1 });
  };
  return calculate();
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
  });

  it('allows module-level arrows and short local arrows', () => {
    const source: string = `// Module-level functions are already reusable, and a short local callback is clear without extraction.
const topLevel: (value: number) => number = (value: number) => {
  const adjusted: number = value + 1;
  return adjusted;
};
function local(): number {
  const short: (value: number) => number = (value: number) => value + 1;
  return short(1);
}`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
  });

  it('exempts a multiline callback passed directly to test()', () => {
    const source: string = `// Test bodies are intentionally multiline callbacks so each test keeps its setup, action, and assertions together in the test runner.
test('converts a value', () => {
  const value: string = 'ready';
  expect(value).toBe('ready');
});`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
  });

  it('does not exempt multiline callbacks nested inside a test() callback', () => {
    const source: string = `// Only the test runner body is exempt; unrelated multiline callbacks inside it should still be evaluated by the extraction rule.
test('converts values', () => {
  const values: readonly string[] = ['ready'];
  values.map((value: string): string => {
    const normalized: string = value.trim();
    const result: string = normalized;
    return result;
  });
});`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
  });

  it('does not exempt a multiline callback passed to it()', () => {
    const source: string = `// The requested exemption targets direct test() registrations only, so other callback APIs keep the existing clean-code requirement.
it('converts a value', () => {
  const value: string = 'ready';
  const expected: string = 'ready';
  expect(value).toBe(expected);
});`;

    expect(diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
  });

  it('requires a complete capture list and an extraction-specific reason for local-arrow exceptions', () => {
    const reason: string = 'This arrow calls super.value(), whose dispatch is bound to the enclosing object method home object and prototype. A module helper loses that binding, this object literal has no class body for a helper method, and a parameter cannot carry lexical super dispatch.';
    const allowedSource: string = `const base = { value(): number { return 1; } };
const derived = {
  __proto__: base,
  calculate(): () => number {
// UNTRUST-ALLOW-LOCAL-ARROW: [] Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable: ${reason}
  const calculate: () => number = () => {
    const value: number = super.value();
    const result: number = value + 1;
    return result;
  };
    return calculate;
  }
}`;
    const rejectedSource: string = `function rejected(): number {
// UNTRUST-ALLOW-LOCAL-ARROW: [] Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable: Needs to stay here.
  const calculate: () => number = () => {
    const value: number = 1;
    const result: number = value;
    return result;
  };
  return calculate();
}`;

    expect(diagnosticsFor(allowedSource).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
    expect(diagnosticsFor(rejectedSource).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toHaveLength(1);
  });

  it('rejects missing and unused closure variables in the exception list', () => {
    const reason: string = 'This callback must retain the exact values it reads at invocation time because supplying them from outside would change the lifecycle behavior and produce invalid results.';
    const missingCaptureSource: string = `function missing(token: string): number {
// UNTRUST-ALLOW-LOCAL-ARROW: [] Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable: ${reason}
  const calculate: () => number = () => {
    const value: number = token.length;
    const result: number = value;
    return result;
  };
  return calculate();
}`;
    const unusedCaptureSource: string = `function unused(token: string, unused: string): number {
// UNTRUST-ALLOW-LOCAL-ARROW: [token, unused] Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable: ${reason}
  const calculate: () => number = () => {
    const value: number = token.length;
    const result: number = value;
    return result;
  };
  return calculate();
}`;

    for (const source of [missingCaptureSource, unusedCaptureSource]) {
      const findings: readonly GateDiagnostic[] = diagnosticsFor(source).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018');
      expect(findings).toHaveLength(1);
      expect(findings[0]!.message).toContain('Detected captures: [token]');
    }
  });

  it('defaults the clean-code rule to on, validates the setting, and supports disabling it', () => {
    expect(defaultPolicy.requireModuleLevelFunctions).toBe("enabled");
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireModuleLevelFunctions).toBe("enabled");
    expect(parseCleanCodePolicy('{}', defaultPolicy).maxLocalArrowLines).toBe(4);
    expect(parseCleanCodePolicy('{}', defaultPolicy).maxEventListenerArrowLines).toBe(7);
    expect(parseCleanCodePolicy('{"requireModuleLevelFunctions":false}', defaultPolicy).requireModuleLevelFunctions).toBe("disabled");
    expect(() => parseCleanCodePolicy('{"requireModuleLevelFunctions":"false"}', defaultPolicy)).toThrow();

    const source: string = `// This function verifies that disabling the configurable rule suppresses an otherwise valid extraction finding.
function convertAll(): number {
  const convert: (value: number) => number = (value: number) => {
    const adjusted: number = value + 1;
    return adjusted;
  };
  return convert(1);
}`;
    const disabledPolicy = parseCleanCodePolicy('{"requireModuleLevelFunctions":false}', defaultPolicy);
    expect(diagnosticsFor(source, disabledPolicy).filter((diagnostic: GateDiagnostic) => diagnostic.code === 'UBGCC0018')).toEqual([]);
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
