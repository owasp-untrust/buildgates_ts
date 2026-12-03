import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import ts from "typescript";
import { afterEach, describe, expect, it, vi } from "vitest";
import { analyzeCompilerOptions, analyzeProgram, analyzeTestDirectories, type GateDiagnostic } from "../src/analyzer.js";
import { defaultPolicy, parseCleanCodePolicy, parseManifest } from "../src/policy.js";

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) fs.rmSync(directory, { recursive: true, force: true });
});

describe("BuildGates", () => {
  it("requires the logged fetch wrapper for global fetch references", () => {
    const source = "fetch('/a'); globalThis.fetch('/b'); window['fetch']('/c'); const alias: typeof fetch = fetch; const { fetch: direct } = globalThis; loggedFetch('/d'); route.fetch();";
    const diagnostics = analyze(source).filter(item => item.code === "UBGLOG0003");
    expect(diagnostics).toHaveLength(6);
    expect(diagnostics.every(item => !item.message.includes('UNTRUST-ALLOW'))).toBe(true);
    const reason = "The logged HTTP transport is the single reviewed boundary that invokes the native implementation after recording the request and response details.";
    expect(analyze("function loggedFetch() {\n// UNTRUST-ALLOW-DIRECT-FETCH: " + reason + "\nfetch('/a'); }").filter(item => item.code === "UBGLOG0003")).toEqual([]);
    expect(analyze("// UNTRUST-ALLOW-DIRECT-FETCH: " + reason + "\nfetch('/a');").filter(item => item.code === "UBGLOG0003")).toHaveLength(1);
  });
  it("requires catch-first logging and logged throws", () => {
    const source = "try { throw new Error('bad'); } catch (error) { recover(); } try { logAndThrow(new Error('bad')); } catch (error) { console.error(error); recover(); } promise.catch(error => { console.error(error); }); promise.catch(error => recover()); promise.catch(handler);";
    const diagnostics = analyze(source);
    expect(diagnostics.filter(item => item.code === "UBGLOG0001")).toHaveLength(3);
    expect(diagnostics.filter(item => item.code === "UBGLOG0002")).toHaveLength(1);
  });
  it("does not require a second log when a catch logs and rethrows its original error", () => {
    const source = "function observeFirestoreOperation<T>(operation: string, pending: Promise<T>): Promise<T> {\n  return pending.catch((error: unknown) => {\n    logFirestoreOperationFailure(operation, error);\n    // The original exception was logged before it reached this catch; rethrowing this exact value preserves it without a duplicate log.\n    throw error;\n  });\n}";
    expect(analyze(source).filter(item => item.code === "UBGLOG0002")).toEqual([]);
  });
  it("requires named field types in defineTypes while allowing named aliases and unrelated types", () => {
    const source = "type MethodT = { kind: string }; type Config = ReturnType<typeof defineTypes<{ Method: { kind: string }; Named: MethodT; Combined: MethodT & { extra: string }; Nested: Array<{ value: string }>; Mapped: { [K in 'x']: string } }>>; defineTypes<{ Other: ({ kind: string }) }>({}); type Outside = { value: { kind: string } };";
    expect(analyze(source).filter(item => item.code === "UBGCC0006")).toHaveLength(5);
    const disabled = parseCleanCodePolicy('{\"requireDefineTypesFieldAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0006")).toEqual([]);
  });

  it("requires named VV field types through aliased and namespace imports", () => {
    const declarations = "declare module '@untrust/vv' { export function defineTypes<T>(value: T): T; }";
    const source = "import { defineTypes as defineValues } from '@untrust/vv'; import * as vv from '@untrust/vv'; type One = ReturnType<typeof defineValues<{ value: { kind: string } }>>; vv.defineTypes<{ value: { kind: string } }>({});";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGCC0006")).toHaveLength(2);
  });

  it("requires named runtime definitions in defineTypes, including aliases and wrapped values", () => {
    const declarations = "declare module '@untrust/vv' { export function defineTypes<T>(value: T): T; }";
    const source = "import { defineTypes as values } from '@untrust/vv'; import * as vv from '@untrust/vv'; const named: object = {}; const defs: { other: object } = { other: named }; values({ Inline: { archetype: 1 }, Wrapped: ({ archetype: 2 } as const), Built: make(), Named: named, Qualified: defs.other }); vv.defineTypes({ Another: { archetype: 3 } }); const grouped: object = { Inline: { archetype: 4 } }; values(grouped); const other: object = { Inline: { archetype: 1 } };";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGCC0006")).toHaveLength(5);
    const disabled = parseCleanCodePolicy('{\"requireDefineTypesFieldAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled, declarations).filter(item => item.code === "UBGCC0006")).toEqual([]);
  });

  it("rejects bare flag identifiers without matching longer identifiers or string contents", () => {
    const source = "const flag: number = 1; const Flagship: number = flag; class Example { readonly Flag: number = 1; } const description: string = 'flag';";
    expect(analyze(source).filter(item => item.code === "UBGCC0007")).toHaveLength(3);
    expect(analyze(source, parseCleanCodePolicy('{\"disallowBareFlagName\":false}', defaultPolicy)).filter(item => item.code === "UBGCC0007")).toEqual([]);
  });

  it("rejects quoted flag property names but not ordinary string values", () => {
    const source = "interface Example { 'flag': number } const object: object = { 'flag': 1 }; const word: string = 'flag';";
    expect(analyze(source).filter(item => item.code === "UBGCC0007")).toHaveLength(2);
  });

  it("rejects boolean fields, including aliases and optional fields, with a reviewed legacy escape hatch", () => {
    const reason = "The external legacy protocol requires this boolean field and changing its wire shape would break existing integrations; the boundary maps it to a domain state.";
    const source = "type Switch = boolean; enum Status { On = 'on', Off = 'off' } interface Example {\n enabled: boolean;\n optional?: Switch;\n state: Status;\n fixed: true;\n // UNTRUST-ALLOW-BOOLEAN: " + reason + "\n legacy: boolean;\n // UNTRUST-ALLOW-BOOLEAN: too short\n unsafe: boolean;\n } class State { readonly active: boolean = true; constructor(readonly visible: boolean) {} }";
    expect(analyze(source).filter(item => item.code === "UBGCC0008")).toHaveLength(5);
    expect(analyze(source, parseCleanCodePolicy('{\"disallowBooleanFields\":false}', defaultPolicy)).filter(item => item.code === "UBGCC0008")).toEqual([]);
  });

  it("defaults new clean-code switches to on and rejects invalid setting types", () => {
    const policy = parseCleanCodePolicy('{}', defaultPolicy);
    expect([policy.requireDefineTypesFieldAlias, policy.disallowBareFlagName, policy.disallowBooleanFields, policy.requireTestCaseModules, policy.requireTestsUnderTestDirectory, policy.requireTestOnlyTypesInsideTests, policy.requireTypeAliasSuffixT, policy.requireTypeScriptSources, policy.requireTestDirectoriesAdjacentToSource, policy.disallowStringLiteralVariableTypes, policy.disallowInlineLiteralUnionVariableTypes, policy.requireTopLevelImports, policy.disallowChainedTernaries, policy.disallowDuplicateArrowTypeAnnotations, policy.preferInterfacesForObjectTypes, policy.requireSimpleTestAssertionValues]).toEqual(Array.from({ length: 16 }, () => "enabled"));
    for (const key of ['requireDefineTypesFieldAlias', 'disallowBareFlagName', 'disallowBooleanFields', 'requireTestCaseModules', 'requireTestsUnderTestDirectory', 'requireTestOnlyTypesInsideTests', 'requireTypeAliasSuffixT', 'requireTypeScriptSources', 'requireTestDirectoriesAdjacentToSource', 'disallowStringLiteralVariableTypes', 'disallowInlineLiteralUnionVariableTypes', 'requireTopLevelImports', 'disallowChainedTernaries', 'disallowDuplicateArrowTypeAnnotations', 'preferInterfacesForObjectTypes', 'requireSimpleTestAssertionValues']) expect(() => parseCleanCodePolicy(JSON.stringify({ [key]: 'false' }), defaultPolicy)).toThrow();
  });

  it("rejects literal and inline literal-union variable annotations while accepting named aliases", () => {
    const source = "const host: '127.0.0.1' = '127.0.0.1'; let mode: 'a' | 'b' | 'c' = 'b'; type AbcEnumT = 'a' | 'b' | 'c'; let accepted: AbcEnumT = 'b'; const text: string = '127.0.0.1';";
    const diagnostics = analyze(source);
    expect(diagnostics.filter(item => item.code === "UBGCC0015")).toHaveLength(1);
    expect(diagnostics.filter(item => item.code === "UBGCC0016")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{"disallowStringLiteralVariableTypes":false,"disallowInlineLiteralUnionVariableTypes":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0015" || item.code === "UBGCC0016")).toEqual([]);
  });

  it("rejects dynamic and non-top-level imports", () => {
    const source = "import { readFile } from 'node:fs'; async function load(): Promise<unknown> { return import('lazy-module'); } namespace Legacy { import path = require('node:path'); export const value: typeof path = path; } readFile;";
    expect(analyze(source).filter(item => item.code === "UBGCC0017")).toHaveLength(2);
    const disabled = parseCleanCodePolicy('{"requireTopLevelImports":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0017")).toEqual([]);
  });

  it("rejects inline import types while accepting top-level type imports", () => {
    const inline = "type InlineServerT = import('ws').Server; const server: InlineServerT = createServer();";
    expect(analyze(inline).filter(item => item.code === "UBGCC0017")).toHaveLength(1);
    const topLevel = "import type { Server } from 'ws'; const server: Server = createServer();";
    expect(analyze(topLevel).filter(item => item.code === "UBGCC0017")).toEqual([]);
  });

  it("requires every test directory in the buildgates root to sit beside src", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-test-directories-"));
    directories.push(directory);
    fs.mkdirSync(path.join(directory, "server", "src"), { recursive: true });
    fs.mkdirSync(path.join(directory, "tests"));
    expect(analyzeTestDirectories(directory, defaultPolicy).filter(item => item.code === "UBGCC0014")).toHaveLength(1);
    fs.mkdirSync(path.join(directory, "src"));
    expect(analyzeTestDirectories(directory, defaultPolicy).filter(item => item.code === "UBGCC0014")).toEqual([]);
    const disabled = parseCleanCodePolicy('{\"requireTestDirectoriesAdjacentToSource\":false}', defaultPolicy);
    expect(analyzeTestDirectories(directory, disabled).filter(item => item.code === "UBGCC0014")).toEqual([]);
  });

  it("requires JavaScript and MJS sources to be converted to TypeScript", () => {
    expect(analyzeJavaScript("export const value = 1;", "source.js").filter(item => item.code === "UBGCC0013")).toHaveLength(1);
    expect(analyzeJavaScript("export const value = 1;", "source.mjs").filter(item => item.code === "UBGCC0013")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"requireTypeScriptSources\":false}', defaultPolicy);
    expect(analyzeJavaScript("export const value = 1;", "source.mjs", disabled).filter(item => item.code === "UBGCC0013")).toEqual([]);
  });

  it("requires the T suffix for type aliases and forbids it on non-alias type declarations", () => {
    const source = "type AllowedT = { value: string }; type MissingSuffix = string; interface RejectedT { value: string } class AlsoRejectedT {} enum EnumRejectedT { Value } interface Accepted { value: string }";
    expect(analyze(source).filter(item => item.code === "UBGCC0012")).toHaveLength(4);
    const disabled = parseCleanCodePolicy('{\"requireTypeAliasSuffixT\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0012")).toEqual([]);
  });

  it("does not require annotations on for-of and for-in bindings", () => {
    // TypeScript does not permit a type annotation on an iteration binding; the iterable's element type supplies it.
    const source = "function visit(items: readonly string[], values: Record<string, string>): void { for (const item of items) console.log(item); for (const key in values) console.log(key); }";
    expect(analyze(source).filter(item => item.code === "UBGCC0001")).toEqual([]);
  });

  it("prefers interfaces for named object types with fields", () => {
    // A named record of fixed fields is an interface contract; interfaces communicate that role and support declaration merging and extension.
    const source = "export type ServerRequestLogContext = {\n  readonly requestId: string;\n  readonly method: string;\n  readonly path: string;\n  readonly remoteAddress: string;\n  readonly contentLength: string;\n};";
    expect(analyze(source).filter(item => item.code === "UBGCC0021")).toHaveLength(1);
  });

  it("requires assertion values to be constants, variables, or zero-argument method calls", () => {
    // Assertion arguments should report results, not perform work; evaluate parameterized calls first and give the result a meaningful local name.
    const source = `function verify(generator: Generator, noRelatedContext: Context): void {
  assert.strictEqual(
    generator.generate("my-project", noRelatedContext, "Explain this."),
    "This is a question about the code in project my-project. You are required to analyze only. No code changes!\\n\\nExplain this."
  );
}`;
    const messageFile: Record<string, string> = JSON.parse(fs.readFileSync(path.resolve("messages.json"), "utf8")) as Record<string, string>;
    const guidance: string | undefined = messageFile["testAssertionSimpleValues"];
    expect(guidance).toBeDefined();
    const diagnostics: GateDiagnostic[] = analyze(source).filter(item => item.code === "UBGCC0023");
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.message).toBe(guidance);
    expect(guidance).toContain("local const");
  });

  it("uses configurable assertion function patterns with exact and wildcard matches", () => {
    // Projects can name their test assertion helpers; glob patterns cover namespaces such as assert.* and prefixed helpers such as assertExists.
    const source = `function verify(generator: Generator): void {
  expect(generator.generate("project"));
  assert.strictEqual(generator.generate("project"), "expected");
  assertExists(generator.generate("project"));
  checkValue(generator.generate("project"));
}`;
    const defaultDiagnostics: GateDiagnostic[] = analyze(source).filter(item => item.code === "UBGCC0023");
    expect(defaultDiagnostics).toHaveLength(3);
    const customPolicy = parseCleanCodePolicy('{"testAssertionFunctions":["check*"]}', defaultPolicy);
    const customDiagnostics: GateDiagnostic[] = analyze(source, customPolicy).filter(item => item.code === "UBGCC0023");
    expect(customDiagnostics).toHaveLength(1);
    expect(() => parseCleanCodePolicy('{"testAssertionFunctions":["", 7]}', defaultPolicy)).toThrow();
  });

  it("allows assertion arguments with member access only", () => {
    // Reading a fixed member is already a value; it performs no work while the assertion is being evaluated.
    const source: string = assertionTestFile("assertExists(article.path);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("allows one single-argument module function inside an assertion", () => {
    // A single module-level computation with one explicit input remains readable and bounded at the assertion site.
    const source: string = assertionTestFile("assert.equal(isSafeTestFlowPath('source project/cases/sample case.flow.json'), true);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("allows one single-argument static function inside an assertion", () => {
    // Static functions are explicit class-level operations and follow the same single-call allowance as module-level functions.
    const source: string = assertionTestFile("assert.equal(TestFlowPath.isSafe('source project/cases/sample case.flow.json'), true);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("allows assertion arguments made from member access", () => {
    // Comparing two already available member values does not hide additional function execution.
    const source: string = assertionTestFile("assert.notStrictEqual(api.token, oldToken);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("allows instanceof checks in assertion arguments", () => {
    // instanceof is a direct type check, not a function call hidden inside the assertion.
    const source: string = assertionTestFile("assert(packageModel instanceof ApiPackage);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("allows zero-argument calls inside an expect value", () => {
    // Zero-argument accessors are permitted because they do not embed caller-controlled work in the assertion.
    const source: string = assertionTestFile("expect(myState.getValue()).toBe(20);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("rejects a second parameterized method call inside an expect value", () => {
    // One module-level single-argument call is allowed, but chaining a second parameterized method obscures the asserted computation.
    const source: string = assertionTestFile("expect(readPublishedSkill(key).archive.equals(skill.archive)).toBe(true);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toHaveLength(1);
  });

  it("allows one module-level single-argument call followed by member access", () => {
    // A single named lookup followed only by member access keeps the computed assertion value easy to identify.
    const source: string = assertionTestFile("expect(readPublishedSkill(key).archive).toEqual(skill.archive);");
    expect(analyze(source).filter(item => item.code === "UBGCC0023")).toEqual([]);
  });

  it("rejects a test assertion that directly invokes a module function with several arguments", () => {
    // A helper call with multiple inputs performs too much work inside the assertion; store its result in a named local before asserting.
    const source: string = `${assertionTestFile("expect(buildChatPromptOptions(workspaces, selectedFolders, selectedFoldersForAI, projectName)).toEqual({ cwd: 'C:/work/two' });")}
function buildChatPromptOptions(workspaces: string[], selectedFolders: string[], selectedFoldersForAI: string[], projectName: string): object {
  return { cwd: projectName };
}`;
    const diagnostics: GateDiagnostic[] = analyze(source).filter(item => item.code === "UBGCC0023");
    expect(diagnostics).toHaveLength(1);
  });

  it("requires named interfaces for long anonymous object types in variable annotations", () => {
    // Short structural shapes can stay inline; longer shapes deserve a reusable, named contract that readers can identify.
    const source = `export const TEST_CASE_METADATA: {
  testType?: 'webapi' | 'internalApi' | 'playwright' | 'vscodeApiMock' | 'vscodeHostIntegration';
  title: string;
  prompt: {
    availability: string;
    history: { when: string; text: string }[] };
} = {
  title: 'closes the class context menu on an outside click without selecting the clicked class',
  testType: 'playwright',
  prompt: {
    availability: 'available',
    history: [
      { when: '2026/11/25 00:00', text: 'Add a visual test that clicking outside an open class context menu closes it without allowing the click to activate the class underneath.' },
    ],
  },
};`;
    const messageFile: Record<string, string> = JSON.parse(fs.readFileSync(path.resolve("messages.json"), "utf8")) as Record<string, string>;
    const guidance: string | undefined = messageFile["inlineObjectTypeNamedInterface"];
    expect(guidance).toBeDefined();
    const diagnostics: GateDiagnostic[] = analyze(source).filter(item => item.code === "UBGCC0022");
    expect(diagnostics).toHaveLength(2);
    expect(diagnostics.every(item => item.message === guidance)).toBe(true);
    expect(guidance).toContain("named interface");
  });

  it("keeps type aliases for unions, intersections, tuples, functions, primitives, and computed object types", () => {
    // Aliases remain appropriate for forms that are not a single fixed-field interface declaration.
    const source = "type StringT = string; type StatusT = 'ready' | 'failed'; type CombinedT = { readonly id: string } & { readonly name: string }; type PairT = readonly [string, number]; type HandlerT = (value: string) => void; type PartialT<T> = Partial<T>; type IndexedT<T> = T[keyof T]; type ConditionalT<T> = T extends string ? string : number; type MappedT<T> = { [K in keyof T]: T[K] };";
    expect(analyze(source).filter(item => item.code === "UBGCC0021")).toEqual([]);
  });

  it("requires test-only interfaces and type aliases to be defined under tests", () => {
    const testOnly = analyzeTestOnlyType("export interface TestOnlyT { readonly value: string; }", "import type { TestOnlyT } from '../src/types'; export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, (value: TestOnlyT) => {}); }");
    expect(testOnly.filter(item => item.code === "UBGCC0011")).toHaveLength(1);
    const shared = analyzeTestOnlyType("export interface SharedT { readonly value: string; } export const value: SharedT = { value: 'production' };", "import type { SharedT } from '../src/types'; export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, (value: SharedT) => {}); }");
    expect(shared.filter(item => item.code === "UBGCC0011")).toEqual([]);
    const disabled = parseCleanCodePolicy('{\"requireTestOnlyTypesInsideTests\":false}', defaultPolicy);
    expect(analyzeTestOnlyType("export type TestOnlyT = string;", "import type { TestOnlyT } from '../src/types'; export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, (value: TestOnlyT) => {}); }", disabled).filter(item => item.code === "UBGCC0011")).toEqual([]);
  });

  it("does not treat types from declaration files as project-owned test-only types", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-external-types-"));
    directories.push(directory);
    fs.mkdirSync(path.join(directory, "src"));
    fs.mkdirSync(path.join(directory, "tests"));
    const declarations = path.join(directory, "external.d.ts");
    const testFile = path.join(directory, "tests", "sample.case.ts");
    fs.writeFileSync(declarations, "declare module 'external-library' { export interface External { value: string } export type ExternalAlias = string; }");
    fs.writeFileSync(testFile, "import type { External, ExternalAlias } from 'external-library'; const value: External = { value: 'a' }; const alias: ExternalAlias = 'b';");
    const program = ts.createProgram([declarations, testFile], { strict: true });
    expect(analyzeProgram(program, defaultPolicy).filter(item => item.code === "UBGCC0011")).toEqual([]);
  });

  it("requires test files to be beneath a test or tests directory that is a sibling of src", () => {
    const source = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(source, "outside.case.ts").filter(item => item.code === "UBGCC0010")).toHaveLength(1);
    expect(analyzeCase(source, "tests/nested.case.ts").filter(item => item.code === "UBGCC0010")).toEqual([]);
    expect(analyzeCase(source, "test/nested.case.ts").filter(item => item.code === "UBGCC0010")).toEqual([]);
    expect(analyzeCase(source, "src/tests/nested.case.ts").filter(item => item.code === "UBGCC0010")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"requireTestsUnderTestDirectory\":false}', defaultPolicy);
    expect(analyzeCase(source, "outside.case.ts", disabled).filter(item => item.code === "UBGCC0010")).toEqual([]);
  });

  it("requires one imported test case per case module with prompt provenance metadata", () => {
    const valid = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', history: [{ when: '2026/11/15 09:35', text: 'Add a test for this behavior.' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(valid).filter(item => item.code === "UBGCC0009")).toEqual([]);
    const unavailable = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'unavailable', reason: 'The test predates prompt provenance.', history: [] } }; export const registerCase = (): void => { it(TEST_CASE_METADATA.title, () => {}); };";
    expect(analyzeCase(unavailable).filter(item => item.code === "UBGCC0009")).toEqual([]);
    const history = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', old: 'Existing description', history: [{ when: '2026/11/15 09:35', text: 'Original request' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(history).filter(item => item.code === "UBGCC0009")).toEqual([]);
    const invalidHistory = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', old: 'Existing description', history: [{ when: '', text: 'Original request' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(invalidHistory).filter(item => item.code === "UBGCC0009")).toHaveLength(1);
    const oldOnly = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available', old: 'Archived text only' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(oldOnly).filter(item => item.code === "UBGCC0009")).toHaveLength(1);
    expect(analyzeCase("test('direct case', () => {});", "diagram.test.ts").filter(item => item.code === "UBGCC0009")).toHaveLength(1);
    const invalidCase = "export const TEST_CASE_METADATA = { title: 'case title', testType: 'internalApi', prompt: { availability: 'available' } }; export function registerCase(): void { test('different title', () => {}); test('another', () => {}); }";
    expect(analyzeCase(invalidCase).filter(item => item.code === "UBGCC0009")).toHaveLength(1);
    const missingMetadata: GateDiagnostic[] = analyzeCase("export function registerCase(): void { test('case title', () => {}); }").filter(item => item.code === "UBGCC0009");
    expect(missingMetadata).toHaveLength(1);
    expect(missingMetadata[0]?.message).toContain("testType");
    expect(missingMetadata[0]?.message).toContain("vscodeHostIntegration");
    const disabled = parseCleanCodePolicy('{\"requireTestCaseModules\":false}', defaultPolicy);
    expect(analyzeCase("test('direct case', () => {});", "diagram.test.ts", disabled).filter(item => item.code === "UBGCC0009")).toEqual([]);
  });
  it("requires a test type and explains how to choose among the supported categories", () => {
    const source = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', history: [{ when: '2026/11/15 09:35', text: 'Add a test for this behavior.' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    const diagnostics: GateDiagnostic[] = analyzeCase(source).filter(item => item.code === "UBGCC0009");
    expect(diagnostics).toHaveLength(1);
    expect(diagnostics[0]?.message).toContain("testType");
    expect(diagnostics[0]?.message).toContain("webapi");
    expect(diagnostics[0]?.message).toContain("internalApi");
    expect(diagnostics[0]?.message).toContain("playwright");
    expect(diagnostics[0]?.message).toContain("vscodeApiMock");
    expect(diagnostics[0]?.message).toContain("vscodeHostIntegration");
    expect(diagnostics[0]?.message).toContain("HTTP or Web API request/response sequences");
    expect(diagnostics[0]?.message).toContain("direct calls to internal classes or APIs");
    expect(diagnostics[0]?.message).toContain("browser UI automation");
    expect(diagnostics[0]?.message).toContain("mocked VS Code API behavior");
    expect(diagnostics[0]?.message).toContain("isolated VS Code Extension Host integration");
  });
  it("requires aliases for ReturnType inside defineTypes type arguments", () => {
    const source = "type ResultT = ReturnType<typeof factory>; type Config = ReturnType<typeof defineTypes<{ A: { archetype: ReturnType<typeof factory>; nested: Array<ReturnType<typeof factory>> } }>>; defineTypes<{ B: ReturnType<typeof factory> }>({}); type Outside = ReturnType<typeof factory>; type Other = ReturnType<typeof other<{ x: ReturnType<typeof factory> }>>;";
    const errors = analyze(source).filter(item => item.code === "UBGCC0005");
    expect(errors).toHaveLength(3);
    expect(errors.every(item => item.message.includes("type alias"))).toBe(true);
    const disabled = parseCleanCodePolicy('{\"requireDefineTypesReturnTypeAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0005")).toEqual([]);
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireDefineTypesReturnTypeAlias).toBe("enabled");
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireQualifiedTypeofAlias).toBe("enabled");
    expect(parseCleanCodePolicy('{\"requireQualifiedTypeofAlias\":false}', defaultPolicy).requireQualifiedTypeofAlias).toBe("disabled");
    expect(() => parseCleanCodePolicy('{\"requireDefineTypesReturnTypeAlias\":\"false\"}', defaultPolicy)).toThrow();
  });

  it("recognizes aliased and namespace defineTypes imports", () => {
    const declarations = "declare module '@untrust/vv' { export function defineTypes<T>(value: T): T; }";
    const source = "import { defineTypes as createValues } from '@untrust/vv'; import * as vv from '@untrust/vv'; type One = ReturnType<typeof createValues<{ value: ReturnType<typeof factory> }>>; type Two = ReturnType<typeof vv.defineTypes<{ value: ReturnType<typeof factory> }>>;";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGCC0005")).toHaveLength(2);
  });
  it("requires direct aliases for qualified typeof type queries but permits runtime typeof", () => {
    const source = "declare const NS: { value: string; nested: { item: number } }; type Value = typeof NS.value; type Wrapped = (typeof NS.nested.item); type Bad = Readonly<typeof NS.value>; let value: typeof NS.value; function f(arg: typeof NS.nested.item): typeof NS.value { throw Error(); } const runtime: string = typeof NS.value; type Whole = typeof NS;";
    expect(analyze(source).filter(item => item.code === "UBGCC0004")).toHaveLength(4);
    const disabled = parseCleanCodePolicy('{\"requireQualifiedTypeofAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0004")).toEqual([]);
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireQualifiedTypeofAlias).toBe("enabled");
    expect(() => parseCleanCodePolicy('{\"requireQualifiedTypeofAlias\":\"false\"}', defaultPolicy)).toThrow();
  });
  it("requires interface properties to occupy separate lines by default", () => {
    const diagnostics = analyze("interface Good {\n first: string;\n second?: number;\n method(): void;\n}\ninterface Bad { a: string; b: number; c: boolean }");
    const violations = diagnostics.filter(item => item.code === "UBGCC0003");
    expect(violations).toHaveLength(2);
    expect(violations.map(item => item.message)).toEqual(["Interface and object members must each occupy a separate line.", "Interface and object members must each occupy a separate line."]);
  });

  it("handles multiline members in interfaces and object type literals", () => {
    const source = "interface Good {\n first: {\n   x: string;\n   y: number\n };\n second: number;\n method(): void;\n}\ninterface Bad { first: {\n  x: string;\n }; second: number }\ntype Other = {\n  a: string;\n  b: number\n };";
    expect(analyze(source).filter(item => item.code === "UBGCC0003")).toHaveLength(4);
  });

  it("checks object literal and type literal members, including nested objects, independently", () => {
    const source = "const value: { first: string; second: number } = { first: 'x', second: 1 }; const nested: object = { first: { inner: 1, other: 2 }, last: 3 }; const okay: object = {\n first: 1,\n second: 2\n}; const [one, two]: number[] = [1, 2];";
    expect(analyze(source).filter(item => item.code === "UBGCC0003")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"interfaceFieldPerLine\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBGCC0003")).toEqual([]);
  });

  it("allows one-line prompt history entries without exempting ordinary long objects", () => {
    const source = "export const TEST_CASE_METADATA = {\n  title: 'example',\n  prompt: {\n    availability: 'available',\n    old: 'previous',\n    history: [\n      { when: '2026/11/15 09:35', text: 'A deliberately long original prompt that stays on one line.' },\n    ],\n  },\n};\nconst ordinary: object = { first: 'A deliberately long value', second: 'Another long value' };";
    const findings = analyze(source).filter(item => item.code === "UBGCC0003");
    expect(findings).toHaveLength(2);
    const multiline = source.replace("{ when: '2026/11/15 09:35', text: 'A deliberately long original prompt that stays on one line.' }", "{\n        when: '2026/11/15 09:35',\n        text: 'A deliberately long original prompt that stays on one line.'\n      }");
    expect(analyze(multiline).filter(item => item.code === "UBGCC0003" && item.message.includes('prompt history'))).toHaveLength(1);
  });

  it("requires every first object member on a new line and two-space nested indentation", () => {
    const valid = "const data: {\n  one: string;\n  veryLongPropertyName: string;\n  anotherLongPropertyName: string\n} = {\n  one: 'x',\n  veryLongPropertyName: 'value',\n  anotherLongPropertyName: 'value'\n};";
    expect(analyze(valid).filter(item => item.code === "UBGCC0003")).toEqual([]);
    const invalid = "const data: object = { first: 1,\n  nested: {\n    firstExtremelyLongPropertyName: 1,\n   secondExtremelyLongPropertyName: 2\n  },\n    misaligned: 3\n}; type Single = { aVeryLongPropertyNameThatMakesThisObjectExceedTheThreshold: string };";
    const errors = analyze(invalid).filter(item => item.code === "UBGCC0003");
    expect(errors).toHaveLength(4);
    expect(errors.filter(item => item.message.includes("first object member"))).toHaveLength(2);
    expect(errors.filter(item => item.message.includes("indented"))).toHaveLength(2);
    const disabled = parseCleanCodePolicy('{\"interfaceFieldPerLine\":false}', defaultPolicy);
    expect(analyze(invalid, disabled).filter(item => item.code === "UBGCC0003")).toEqual([]);
  });

  it("keeps short objects on one line and applies the 60-character limit without indentation", () => {
    const shortObject = `{ a: '${'x'.repeat(51)}' }`;
    expect(shortObject.length).toBe(60);
    const exactly = `function f() {\n        const item: object = ${shortObject};\n}`;
    expect(analyze(exactly).filter(item => item.code === "UBGCC0003")).toEqual([]);
    const over = `const item: object = { a: '${'x'.repeat(52)}' };`;
    expect(analyze(over).filter(item => item.code === "UBGCC0003")).toHaveLength(1);
    const split = "const bounds: object = {\n  minimum: 1,\n  maximum: 100\n};";
    expect(analyze(split).filter(item => item.code === "UBGCC0003").map(item => item.message)).toEqual(["This object is 60 characters or shorter; keep it on one line. For longer objects, put each member on its own line."]);
    const inline = "const bounds: object = { minimum: 1, maximum: 100 };";
    expect(analyze(inline).filter(item => item.code === "UBGCC0003")).toEqual([]);
    expect(analyze("type Empty = {\n};").filter(item => item.code === "UBGCC0003")).toHaveLength(1);
    const withComment = "const bounds: object = {\n  // Keep this explanation with its field.\n  minimum: 1\n};";
    expect(analyze(withComment).filter(item => item.code === "UBGCC0003")).toEqual([]);
  });

  it("reports the original multiline short union variant", () => {
    const source = fs.readFileSync(new URL("./fixtures/ubg017/test-flow-union-original.ts.txt", import.meta.url), "utf8");
    const findings = analyze(source).filter(item => item.code === "UBGCC0003");
    expect(findings.length).toBeGreaterThan(0);
  });

  it("allows the recommended short-line formatting for union variants", () => {
    const source = fs.readFileSync(new URL("./fixtures/ubg017/test-flow-union-well-formatted.ts.txt", import.meta.url), "utf8");
    expect(analyze(source).filter(item => item.code === "UBGCC0003")).toEqual([]);
  });

  it("allows union object fields indented beyond the union branch line without prescribing an indent width", () => {
    const source = "// Union fields need only be indented beyond the branch opener; the formatter must not prescribe a fixed indent width.\nexport type ClassChangeT =\n  | ClassRenameChange\n  | {\n   kind: 'source';\n   before: { sourceFile: string; modifiedAt: string };\n   after: { sourceFile: string; modifiedAt: string };\n }\n  | {\n   kind: 'usage';\n   before: 'ex' | 'dto' | 'none';\n   after: 'ex' | 'dto' | 'none';\n }\n  | {\n   kind: 'class';\n   before: 'partial' | 'deleted' | 'delegate' | 'union' | 'alias' | 'complete';\n   after: 'partial' | 'deleted' | 'delegate' | 'union' | 'alias' | 'complete';\n }\n  | {\n   kind: 'member';\n   before: MemberUpdate | 'absent';\n   after: MemberUpdate | 'absent';\n   overloadRenames: OverloadRename[]\n }\n  | {\n   kind: 'relation';\n   before: RelationUpdate | 'absent';\n   after: RelationUpdate | 'absent'\n };";
    expect(analyze(source).filter(item => item.code === "UBGCC0003")).toEqual([]);
  });

  it("rejects methods and other interface members sharing a line", () => {
    const source = "interface Repository { get(): string; update(value: string): void }\ninterface Mixed { value: string; run(): void; (value: string): void; new(): object; [key: string]: unknown }";
    expect(analyze(source).filter(item => item.code === "UBGCC0003")).toHaveLength(5);
    expect(analyze(source, parseCleanCodePolicy('{\"interfaceFieldPerLine\":false}', defaultPolicy)).filter(item => item.code === "UBGCC0003")).toEqual([]);
  });

  it("lets the clean-code category disable or enable interface formatting", () => {
    const source = "// The example has two same-line members, so its formatting finding must follow the category switch.\ninterface Example { a: string; b: number }";
    expect(analyze(source, parseCleanCodePolicy('{"interfaceFieldPerLine":false}', defaultPolicy)).filter(item => item.code === "UBGCC0003")).toEqual([]);
    expect(analyze(source, parseCleanCodePolicy('{"interfaceFieldPerLine":true}', defaultPolicy)).filter(item => item.code === "UBGCC0003")).toHaveLength(1);
    expect(parseCleanCodePolicy('{}', defaultPolicy).interfaceFieldPerLine).toBe("enabled");
    expect(() => parseCleanCodePolicy('{"interfaceFieldPerLine":"false"}', defaultPolicy)).toThrow();
  });

  it("loads the clean-code category file through the active manifest", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-clean-code-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true }, files: ["sample.ts"] }));
    fs.writeFileSync(path.join(directory, "sample.ts"), "// Same-line fields intentionally exercise the active clean-code formatting setting.\ninterface Example { first: string; second: number }");
    writeCliConfiguration(directory);
    const command = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json"), "--config", path.join(directory, "active-buildgates.json")], { encoding: "utf8" });
    expect(command().status).toBe(1);
    writeCategoryOverride(directory, "clean-code.json", { interfaceFieldPerLine: false });
    expect(command().status).toBe(0);
    writeCategoryOverride(directory, "clean-code.json", { interfaceFieldPerLine: true });
    expect(command().status).toBe(1);
    writeCategoryOverride(directory, "clean-code.json", { interfaceFieldPerLine: "false" });
    expect(command().status).toBe(2);
  });

  it("applies type-alias switches through the clean-code category file", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-aliases-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ files: ["sample.ts"] }));
    fs.writeFileSync(path.join(directory, "sample.ts"), "// Qualified typeof and ReturnType clauses need aliases to avoid repeating complex types inline.\ndeclare const values: { item: string }; declare function defineTypes<T>(value: T): T; const value: typeof values.item = ''; type Example = ReturnType<typeof defineTypes<{ item: ReturnType<() => string> }>>;");
    writeCliConfiguration(directory);
    const command = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json"), "--config", path.join(directory, "active-buildgates.json")], { encoding: "utf8" });
    const enabled = command();
    expect(enabled.status).toBe(1);
    expect(enabled.stderr).toContain("UBGCC0004");
    expect(enabled.stderr).toContain("UBGCC0005");
    writeCategoryOverride(directory, "clean-code.json", { interfaceFieldPerLine: false, requireQualifiedTypeofAlias: false, requireDefineTypesReturnTypeAlias: false, requireTypeAliasSuffixT: false });
    expect(command().status).toBe(0);
  });

  it("applies VV type and naming switches through the clean-code category file", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-states-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true }, files: ["sample.ts"] }));
    fs.writeFileSync(path.join(directory, "sample.ts"), "// Inline VV shapes, bare flag names, and boolean state obscure named domain concepts.\ndeclare function defineTypes<T>(value: T): T; type Config = ReturnType<typeof defineTypes<{ Value: { kind: string } }>>; interface Example { flag: boolean }");
    writeCliConfiguration(directory);
    const command = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json"), "--config", path.join(directory, "active-buildgates.json")], { encoding: "utf8" });
    const enabled = command();
    expect(enabled.status).toBe(1);
    for (const code of ["UBGCC0006", "UBGCC0007", "UBGCC0008"]) expect(enabled.stderr).toContain(code);
    writeCategoryOverride(directory, "clean-code.json", { interfaceFieldPerLine: false, requireDefineTypesFieldAlias: false, disallowBareFlagName: false, disallowBooleanFields: false, requireTypeAliasSuffixT: false });
    expect(command().status).toBe(0);
  });

  it("defaults missing gate flags to enabled and warns while still validating other settings", () => {
    // Missing Boolean flags must not silently disable a gate: enable the gate, warn, and continue validating non-flag settings.
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-manifest-validation-"));
    directories.push(directory);
    writeCliConfiguration(directory);
    const manifestPath: string = path.join(directory, "active-buildgates.json");
    expect(parseManifest(manifestPath).requireModuleLevelFunctions).toBe("enabled");
    const warning: ReturnType<typeof vi.spyOn> = vi.spyOn(console, "warn").mockImplementation((): void => undefined);
    fs.writeFileSync(path.join(directory, "security.json"), '{"requireNullishJustification":true,"minimumJustificationCharacters":120,"nullishJustificationMarker":"UNTRUST-ALLOW-NULLISH:","enforceMemberState":true,"memberPrefix":"","detectSupersetTypes":true}');
    expect(parseManifest(manifestPath).disallowDynamicObjectAccess).toBe("enabled");
    expect(warning).toHaveBeenCalledWith(expect.stringContaining("missing gate flag 'disallowDynamicObjectAccess'; defaulting to true."));
    warning.mockRestore();
    fs.copyFileSync(path.resolve("security.example.json"), path.join(directory, "security.json"));
    fs.writeFileSync(manifestPath, JSON.stringify({ apiBans: "api-bans.json", security: "api-bans.json", cleanCode: "clean-code.json", logging: "logging.json", compiler: "compiler.json" }));
    expect(() => parseManifest(manifestPath)).toThrow("own JSON file");
  });

  it("reports project-reference parsing failures with a configuration diagnostic", () => {
    // A missing tsc reference must produce a configuration diagnostic instead of crashing or silently skipping that project.
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-project-reference-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ files: [], references: [{ path: "./missing-project" }] }));
    writeCliConfiguration(directory);
    const result = spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json"), "--config", path.join(directory, "active-buildgates.json")], { encoding: "utf8" });
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("UBGCFG0003");
    expect(result.stderr).toContain("missing-project");
  });

  it("assigns diagnostics to semantic categories and applies each category switch", () => {
    const source = "// These examples intentionally trigger security, clean-code, and logging rules to verify category ownership and independent switches.\nconst value: Record<string, number> = {}; const key: string = 'x'; value[key]; let count = 1; try { throw new Error('failure'); } catch (error) { recover(); }";
    const diagnostics = analyze(source);
    expect(diagnostics.map(item => item.code)).toContain("UBGSEC0003");
    expect(diagnostics.map(item => item.code)).toContain("UBGSEC0005");
    expect(diagnostics.map(item => item.code)).toContain("UBGCC0001");
    expect(diagnostics.map(item => item.code)).toContain("UBGLOG0001");
    const securityDisabled = analyze(source, { ...defaultPolicy, disallowDynamicObjectAccess: false, requireMapInsteadOfRecord: false });
    expect(securityDisabled.map(item => item.code)).not.toContain("UBGSEC0003");
    expect(securityDisabled.map(item => item.code)).not.toContain("UBGSEC0005");
    expect(securityDisabled.map(item => item.code)).toContain("UBGCC0001");
    const loggingDisabled = analyze(source, { ...defaultPolicy, requireCatchFirstLogging: false });
    expect(loggingDisabled.map(item => item.code)).not.toContain("UBGLOG0001");
  });

  it("rejects null and undefined without a reviewed justification", () => {
    const diagnostics = analyze("// Null and undefined introduce missing-value states that need a documented boundary reason.\nconst m_a = null; const m_b = undefined;");
    expect(diagnostics.filter(item => item.code === "UBGSEC0001")).toHaveLength(2);
  });

  it("allows the standard non-null object check in an is-prefixed predicate", () => {
    const source = "// This type predicate uses the standard object-and-not-null check before inspecting its fields.\nexport function isFieldType(value: unknown): boolean {\n  return typeof value === 'object' && value !== null && 'arg' in value && typeof value.arg === 'string' && 't' in value && isCompositeType(value.t) && (!('mutability' in value) || value.mutability === 'm' || value.mutability === 'x' || value.mutability === 'r');\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0001")).toEqual([]);
  });

  it("allows the standard non-null object check in a type guard", () => {
    const source = "// The function's type-guard return makes this standard object check safe without a nullish justification.\nfunction isPlainObject(value: unknown): value is Record<string, unknown> {\n\treturn typeof value === 'object' && value !== null && !Array.isArray(value)\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0001")).toEqual([]);
  });

  it("exempts the standard non-null object check in any function or top-level expression", () => {
    const source = "// The exact typeof-object-and-not-null check prevents property access on null regardless of the enclosing function name.\nexport function registerColorsFromThemes(definitions: TLThemes): void {\n\tfor (const def of Object.values(definitions)) {\n\t\tfor (const colorPalette of [def.colors.light, def.colors.dark]) {\n\t\t\tfor (const [key, value] of Object.entries(colorPalette)) {\n\t\t\t\tif (typeof value === 'object' && value !== null) {\n\t\t\t\t\tcolorNames.add(key as TLDefaultColorStyle)\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\ndeclare const candidate: unknown;\nconst isNonNullObject: boolean = typeof candidate === 'object' && candidate !== null;";
    expect(analyze(source).filter(item => item.code === "UBGSEC0001")).toEqual([]);
  });

  it("exempts nullish values used in a return expression of an is-prefixed function", () => {
    const source = "// An is-prefixed function uses these nullish checks as part of its returned boolean validation result.\nexport function isClassDetails(value: unknown): boolean {\n  return value !== null && value !== undefined;\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0001")).toEqual([]);
  });

  it("still requires justification for nullish return checks in functions without an is prefix", () => {
    const source = "// This function is not an is-prefixed validator, so its nullish return checks need justification.\nexport function hasClassDetails(value: unknown): boolean {\n  return value !== null && value !== undefined;\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0001")).toHaveLength(2);
  });

  it("allows a reviewed nullish exception and native private state", () => {
    const reason: string = "This legacy wire adapter immediately transforms the missing value into a validated explicit domain variant before it reaches application behavior.";
    const diagnostics: readonly GateDiagnostic[] = analyze("// UNTRUST-ALLOW-NULLISH: " + reason + "\nconst m_a: undefined = undefined;\nclass Example { #value = 1; }");
    expect(diagnostics).toEqual([]);
  });

  it("rejects dynamic ordinary object access but permits array indexing", () => {
    const diagnostics = analyze("// Arbitrary object keys are risky, while a numeric array index addresses a defined sequence.\nconst data: Record<string, number> = {}; const key = 'x'; data[key]; const values = [1]; values[0];");
    expect(diagnostics.filter(item => item.code === "UBGSEC0003")).toHaveLength(1);
  });

  it("allows dynamic object access when the key comes from a hardcoded literal list", () => {
    const source = "// The accessor is constrained to this hardcoded allowlist, so it cannot introduce attacker-chosen object keys.\ntype JsonMap = { [key: string]: unknown }; function collect(candidate: JsonMap): JsonMap {\n  const record: JsonMap = {};\n  for (const key of ['code', 'errno', 'syscall', 'status', 'statusCode', 'type', 'source'] as const) {\n    const value: unknown = candidate[key];\n    if (typeof value === 'string' || typeof value === 'number') record[key] = value;\n  }\n  return record;\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0003")).toEqual([]);
  });

  it("allows in checks when every key comes from a hardcoded required-key list", () => {
    // The callback can only check keys written in this source-controlled list; treating this as attacker-chosen access is a false positive.
    const source = "type CallObject = { [key: string]: unknown }; function isCallObject(callObject: CallObject): boolean {\n  const requiredKeys: readonly string[] = ['module', 'classOrInterface', 'object', 'singleton', 'calltype', 'call', 'parameters', 'return-type'];\n  if (!requiredKeys.every((key: string) => key in callObject)) return false;\n  return true;\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0003")).toEqual([]);
  });

  it("still rejects every checks with a key list supplied from outside the source", () => {
    // A caller-controlled list does not provide the same fixed-key guarantee as a hardcoded allowlist.
    const source = "type CallObject = { [key: string]: unknown }; function hasKeys(value: CallObject, requiredKeys: readonly string[]): boolean {\n  return requiredKeys.every((key: string) => key in value);\n}";
    expect(analyze(source).filter(item => item.code === "UBGSEC0003")).toHaveLength(1);
  });

  it("rejects var and inferred const or let declarations", () => {
    const diagnostics = analyze("var oldStyle: number = 1; const inferred = 2; let changed = 3; const explicit: number = 4;");
    expect(diagnostics.filter(item => item.code === "UBGCC0001")).toHaveLength(3);
  });

  it("requires variable annotations and explicit return types on variable-bound arrows", () => {
    const diagnostics = analyze("// The first arrow lacks its own return type; the second has one but redundantly repeats the full variable signature.\nconst accepted: (value: string) => number = (value: string) => value.length; const rejected: (value: string) => number = (value: string): number => value.length;");
    const errors = diagnostics.filter(item => item.code === "UBGCC0001");
    expect(errors).toHaveLength(1);
    expect(errors[0]?.message).toContain("require an explicit return type annotation");
    expect(diagnostics.filter(item => item.code === "UBGCC0020")).toHaveLength(1);
  });

  it("requires try methods to return a chainable neverthrow result", () => {
    const declarations = "declare module 'neverthrow' { export type Result<T, E> = { readonly value: T | E }; export class ResultAsync<T, E> {} }";
    const accepted = analyze("import type { Result, ResultAsync } from 'neverthrow'; class Parser { tryParse(): Result<string, Error> { throw new Error('test'); } tryLoad(): ResultAsync<string, Error> { throw new Error('test'); } }", defaultPolicy, declarations);
    const rejected = analyze("class Parser { tryParse(): string { return 'raw'; } TryLoad() { return Promise.resolve('raw'); } }");
    expect(accepted.filter(item => item.code === "UBGCC0002")).toEqual([]);
    expect(rejected.filter(item => item.code === "UBGCC0002")).toHaveLength(2);
  });

  it("requires explicitly enabled nullability compiler options when configured", () => {
    const policy = { ...defaultPolicy, requireStrictNullChecks: "enabled" as const, requireExactOptionalPropertyTypes: "enabled" as const };
    const disabled = analyzeCompilerOptions("tsconfig.json", { strict: false, strictNullChecks: false, exactOptionalPropertyTypes: false }, policy);
    expect(disabled.filter(item => item.code === "UBGCFG0001" || item.code === "UBGCFG0002")).toHaveLength(2);
    expect(analyzeCompilerOptions("tsconfig.json", { strict: true, exactOptionalPropertyTypes: true }, policy)).toEqual([]);
  });

  it("rejects object composition and configured imports before duplicate call diagnostics", () => {
    const policy = {
      ...defaultPolicy,
      forbiddenImports: [{ module: "blocked", message: "Use the approved adapter." }],
      forbiddenCalls: [...defaultPolicy.forbiddenCalls, { symbol: "blocked.merge", message: "Use Map." }]
    };
    const diagnostics = analyze("import * as blocked from 'blocked'; const merged = { ...input }; blocked.merge();", policy, "declare const input: object;");
    expect(diagnostics.map(item => item.code)).toContain("UBGAPI0002");
    expect(diagnostics.map(item => item.code)).toContain("UBGSEC0004");
    expect(diagnostics.map(item => item.code)).not.toContain("UBGAPI0001");
  });

  it("allows spreading an array into a variadic call", () => {
    const declarations = "interface DocumentReference { doc(name: string): DocumentReference } interface DocumentSnapshot {} interface Collection { doc(name: string): DocumentReference } interface Transaction { getAll(...references: DocumentReference[]): Promise<DocumentSnapshot[]> } interface ClassUpdate { name: string } declare const classes: ClassUpdate[]; declare const transaction: Transaction; declare const projectName: string;";
    const source = "// Spreading this array only supplies positional arguments to a variadic API; it does not merge object keys.\nclass Repository {\n  readonly #collection: string = 'classes';\n  #collectionForProject(projectName: string, collectionName: string): Collection { throw new Error(projectName + collectionName); }\n  async load(): Promise<void> {\n    const references: DocumentReference[] = classes.map((item: ClassUpdate) => this.#collectionForProject(projectName, `${this.#collection}_snapshots`).doc(item.name));\n    const snapshots: DocumentSnapshot[] = await transaction.getAll(...references);\n    void snapshots;\n  }\n}";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGSEC0004")).toEqual([]);
  });

  it("allows conditional spreads of explicitly selected fields from a raw object", () => {
    const declarations = "declare const raw: { port?: unknown; authtoken: string; workspaceLastModified: string; trustedOrigins?: unknown }; declare const workspaceFolders: readonly string[]; declare const promptResponses: readonly string[]; declare const codeResponses: readonly string[]; declare const testFlowResponses: readonly string[];";
    const source = "// Each spread branch is empty or explicitly names its only output field, preventing unknown input keys from being copied.\nfunction createConfig(): object {\n  return {\n    ...(raw.port === undefined ? {} : { port: raw.port as number }),\n    authtoken: raw.authtoken,\n    workspaceFolders,\n    workspaceLastModified: raw.workspaceLastModified,\n    promptResponses,\n    codeResponses,\n    testFlowResponses,\n    ...(raw.trustedOrigins === undefined ? {} : { trustedOrigins: raw.trustedOrigins as string[] })\n  };\n}";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGSEC0004")).toEqual([]);
  });

  it("allows spreading a fixed hardcoded prompt defaults object", () => {
    const declarations = "declare const TEST_CASE_METADATA: { title: string }; declare const WORKSPACES: readonly string[]; declare const THIRD_WORKSPACE_URI: string; declare const SECOND_WORKSPACE_URI: string; declare const FIRST_WORKSPACE_URI: string; declare function it(title: string, run: () => void): void; declare function buildChatPromptOptions(...args: unknown[]): object; declare function expect(value: unknown): { toEqual(expected: unknown): void };";
    const source = "export function registerChatWorkspaceOptionsCase(): void {\n  it(TEST_CASE_METADATA.title, () => {\n    // These fields are hardcoded in this local object, so spreading it cannot introduce unknown keys.\n    const promptDefaults: object = {\n      projectName: 'mock-project',\n      relatedFile: '',\n      relatedClass: '',\n      relatedMember: '' };\n    expect(buildChatPromptOptions(WORKSPACES, [THIRD_WORKSPACE_URI], [SECOND_WORKSPACE_URI], 'mock-project')).toEqual({\n      cwd: 'C:/work/two',\n      workFolders: ['C:/work/three'],\n      ...promptDefaults });\n    expect(buildChatPromptOptions(WORKSPACES, [], [SECOND_WORKSPACE_URI, FIRST_WORKSPACE_URI], 'mock-project')).toEqual({\n      cwd: 'C:/work/one',\n      workFolders: ['C:/work/two'],\n      ...promptDefaults });\n    expect(buildChatPromptOptions(WORKSPACES, [THIRD_WORKSPACE_URI, SECOND_WORKSPACE_URI], [], 'mock-project')).toEqual({\n      cwd: 'C:/work/two',\n      workFolders: ['C:/work/three'],\n      ...promptDefaults });\n    expect(buildChatPromptOptions(WORKSPACES, [], [], 'mock-project')).toEqual({\n      cwd: 'C:/work/one',\n      workFolders: ['C:/work/two', 'C:/work/three'],\n      ...promptDefaults,\n    });\n  });\n}";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGSEC0004")).toEqual([]);
  });

  it("checks nullish diagnostics for locals that directly control conditional field spreads", () => {
    const source = "function handleCanvasContextMenu(event: React.MouseEvent<HTMLDivElement>): void {\n  const name: string = selectedClass(event.target);\n  if (!name) return;\n  event.preventDefault();\n  contextMenuIsOpen.current = true;\n  const target: Element | null = event.target instanceof Element ? event.target.closest('[data-method-index]') : null;\n  const memberTooltip: string | undefined = target?.getAttribute('data-method-tooltip') ?? undefined;\n  const classBox: Element | null = event.target instanceof Element ? event.target.closest('[data-class-name]') : null;\n  const nameBarTarget: Element | null = event.target instanceof Element ? event.target.closest('text[joint-selector=\"headerText\"], text[joint-selector=\"label\"], rect[joint-selector=\"header\"]') : null;\n  const plainClassBodyTarget: Element | null = classBox?.classList.contains('joint-type-standard-rectangle') ? event.target instanceof Element ? event.target.closest('rect[joint-selector=\"body\"]') : null : null;\n  // These locals directly decide whether fixed result fields are added; target and classBox only feed other values.\n  setContextMenu({\n    status: 'open',\n    className: name,\n    x: event.clientX,\n    y: event.clientY,\n    ...(memberTooltip ? { memberTooltip } : {}),\n    ...(nameBarTarget || plainClassBodyTarget ? { showActualCode: true } : {}),\n  });\n}";
    const diagnostics = analyze(source).filter(item => item.code === "UBGSEC0001");
    expect(diagnostics.filter(item => [8, 10, 11].includes(item.line))).toEqual([]);
    expect(diagnostics.some(item => item.line === 7 || item.line === 9)).toBe(true);
  });

  it("rejects chained ternary expressions and allows a single ternary", () => {
    const chained = "// Nested decisions are difficult to scan; split this expression into named steps or if/else branches.\nconst plainClassBodyTarget: Element | null = classBox?.classList.contains('joint-type-standard-rectangle') ? event.target instanceof Element ? event.target.closest('rect[joint-selector=\"body\"]') : null : null;";
    const single = "// A single conditional remains clear and concise, so it is allowed.\nconst nameBarTarget: Element | null = event.target instanceof Element ? event.target.closest('text[joint-selector=\"headerText\"], text[joint-selector=\"label\"], rect[joint-selector=\"header\"]') : null;";
    expect(analyze(chained).filter(item => item.code === "UBGCC0019")).toHaveLength(1);
    expect(analyze(single).filter(item => item.code === "UBGCC0019")).toEqual([]);
  });

  it("reports nullish string values without spread use and suggests an empty-string sentinel", () => {
    const source = "// Without a conditional spread use, this remains a nullish value; an empty string can serve as a sentinel only if the domain forbids it.\nconst memberTooltip: string | undefined = target?.getAttribute('data-method-tooltip') ?? undefined;";
    const diagnostics = analyze(source).filter(item => item.code === "UBGSEC0001");
    expect(diagnostics.length).toBeGreaterThan(0);
    expect(diagnostics.every(item => item.message.includes("empty string") && item.message.includes("otherwise forbids empty strings"))).toBe(true);
  });

  it("reports nullish non-string values without suggesting an empty string", () => {
    const source = "// Element references cannot use an empty string as a substitute for a missing value.\nconst classBox: Element | null = event.target instanceof Element ? event.target.closest('[data-class-name]') : null;";
    const diagnostics = analyze(source).filter(item => item.code === "UBGSEC0001");
    expect(diagnostics.length).toBeGreaterThan(0);
    expect(diagnostics.every(item => !item.message.includes("empty string"))).toBe(true);
  });

  it("allows checking whether an optional union-specific field is present", () => {
    const declarations = "declare const details: { state: string; aliasType?: object }; declare let result: { unionPanels?: object }; declare function unionPanels(value: object): object;";
    const source = "// The discriminant and optional-field check safely narrow this union before reading aliasType.\nif (details.state === 'union' && details.aliasType !== undefined) result.unionPanels = unionPanels(details.aliasType);";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBGSEC0001")).toEqual([]);
  });

  it("allows an explicit arrow return annotation", () => {
    const source = "// The arrow itself states its return type; this annotation is valid and must not be rejected.\nconst addRelationTarget: (relation: Relation) => void = (relation: Relation): void => { graphClassTargets(relation.target).forEach((target: string) => nodeNames.add(target)); };";
    expect(analyze(source).filter(item => item.code === "UBGCC0001")).toEqual([]);
  });

  it("reports a duplicate type when both the variable and its complete arrow signature are typed", () => {
    const source = "// The fully typed arrow defines this variable's signature, so repeating the function type on the variable is redundant.\nconst addRelationTarget: (relation: Relation) => void = (relation: Relation): void => { graphClassTargets(relation.target).forEach((target: string) => nodeNames.add(target)); };";
    expect(analyze(source).filter(item => item.code === "UBGCC0020")).toHaveLength(1);
  });

  it("accepts a complete arrow signature without repeating the variable type", () => {
    const source = "// The arrow declares its parameter and return types, so the const does not need a duplicate annotation.\nconst addRelationTarget = (relation: Relation): void => { graphClassTargets(relation.target).forEach((target: string) => nodeNames.add(target)); };";
    expect(analyze(source).filter(item => item.code === "UBGCC0001")).toEqual([]);
  });

  it("requires a return annotation on a variable-bound arrow", () => {
    const source = "// The parameter is typed but the arrow's return is not, so the variable-bound function signature is incomplete.\nconst addRelationTarget = (relation: Relation) => { graphClassTargets(relation.target).forEach((target: string) => nodeNames.add(target)); };";
    expect(analyze(source).filter(item => item.code === "UBGCC0001")).toHaveLength(1);
  });
});

function analyze(source: string, policy = defaultPolicy, declarations = "") {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-ts-"));
  directories.push(directory);
  const fileName = path.join(directory, "sample.ts");
  fs.writeFileSync(fileName, declarations + "\n" + source);
  const program = ts.createProgram([fileName], { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, strict: true });
  return analyzeProgram(program, policy);
}

function assertionTestFile(assertionLine: string): string {
  return `interface ArticleT { path: string; }
interface ApiT { token: string; }
interface StateT { getValue(): number; }
interface SkillArchiveT { equals(other: SkillArchiveT): boolean; }
interface SkillT { archive: SkillArchiveT; }
declare const article: ArticleT;
declare const api: ApiT;
declare const oldToken: string;
declare const packageModel: unknown;
declare const myState: StateT;
declare const skill: SkillT;
declare const key: string;
declare function assert(value: unknown): void;
declare namespace assert {
  function equal(actual: unknown, expected: unknown): void;
  function notStrictEqual(actual: unknown, expected: unknown): void;
}
declare function assertExists(value: unknown): void;
declare function expect(value: unknown): { toBe(expected: unknown): void; toEqual(expected: unknown): void; };
declare function isSafeTestFlowPath(value: string): boolean;
declare function readPublishedSkill(skillKey: string): SkillT;
declare class ApiPackage {}
declare class TestFlowPath {
  static isSafe(value: string): boolean;
}
function assertionTest(): void {
  ${assertionLine}
}`;
}

function analyzeCase(source: string, fileBaseName = "sample.case.ts", policy = defaultPolicy) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-test-case-"));
  directories.push(directory);
  const fileName = path.join(directory, fileBaseName);
  fs.mkdirSync(path.join(directory, "src"));
  fs.mkdirSync(path.dirname(fileName), { recursive: true });
  fs.writeFileSync(fileName, source);
  const program = ts.createProgram([fileName], { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, strict: true });
  return analyzeProgram(program, policy);
}

function analyzeTestOnlyType(productionSource: string, testSource: string, policy = defaultPolicy) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-test-only-type-"));
  directories.push(directory);
  const sourceDirectory = path.join(directory, "src");
  const testDirectory = path.join(directory, "tests");
  fs.mkdirSync(sourceDirectory);
  fs.mkdirSync(testDirectory);
  const productionFile = path.join(sourceDirectory, "types.ts");
  const testFile = path.join(testDirectory, "sample.case.ts");
  fs.writeFileSync(productionFile, productionSource);
  fs.writeFileSync(testFile, testSource);
  const program = ts.createProgram([productionFile, testFile], { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, strict: true });
  return analyzeProgram(program, policy);
}

function analyzeJavaScript(source: string, fileBaseName: string, policy = defaultPolicy) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-javascript-"));
  directories.push(directory);
  const fileName = path.join(directory, fileBaseName);
  fs.writeFileSync(fileName, source);
  const program = ts.createProgram([fileName], { allowJs: true, checkJs: false, target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext });
  return analyzeProgram(program, policy);
}

function writeCliConfiguration(directory: string): void {
  const categoryFiles: readonly string[] = ["active-buildgates.example.json", "api-bans.example.json", "security.example.json", "clean-code.example.json", "logging.example.json", "compiler.example.json"];
  for (const exampleFile of categoryFiles) {
    const destinationName: string = exampleFile.replace(".example", "");
    fs.copyFileSync(path.resolve(exampleFile), path.join(directory, destinationName));
  }
}

function writeCategoryOverride(directory: string, fileName: string, overrides: object): void {
  const filePath: string = path.join(directory, fileName);
  const current: object = JSON.parse(fs.readFileSync(filePath, "utf8")) as object;
  fs.writeFileSync(filePath, JSON.stringify({ ...current, ...overrides }, null, 2));
}
