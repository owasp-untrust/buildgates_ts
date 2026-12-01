import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import ts from "typescript";
import { afterEach, describe, expect, it } from "vitest";
import { analyzeCompilerOptions, analyzeProgram, analyzeTestDirectories, type GateDiagnostic } from "../src/analyzer.js";
import { defaultPolicy, parseCleanCodePolicy, parsePolicy } from "../src/policy.js";

const directories: string[] = [];
afterEach(() => {
  for (const directory of directories.splice(0)) fs.rmSync(directory, { recursive: true, force: true });
});

describe("BuildGates", () => {
  it("requires the logged fetch wrapper for global fetch references", () => {
    const source = "fetch('/a'); globalThis.fetch('/b'); window['fetch']('/c'); const alias: typeof fetch = fetch; const { fetch: direct } = globalThis; loggedFetch('/d'); route.fetch();";
    const diagnostics = analyze(source).filter(item => item.code === "UBG031");
    expect(diagnostics).toHaveLength(6);
    expect(diagnostics.every(item => !item.message.includes('UNTRUST-ALLOW'))).toBe(true);
    const reason = "The logged HTTP transport is the single reviewed boundary that invokes the native implementation after recording the request and response details.";
    expect(analyze("function loggedFetch() {\n// UNTRUST-ALLOW-DIRECT-FETCH: " + reason + "\nfetch('/a'); }").filter(item => item.code === "UBG031")).toEqual([]);
    expect(analyze("// UNTRUST-ALLOW-DIRECT-FETCH: " + reason + "\nfetch('/a');").filter(item => item.code === "UBG031")).toHaveLength(1);
  });
  it("requires catch-first logging and logged throws", () => {
    const source = "try { throw new Error('bad'); } catch (error) { recover(); } try { logAndThrow(new Error('bad')); } catch (error) { console.error(error); recover(); } promise.catch(error => { console.error(error); }); promise.catch(error => recover()); promise.catch(handler);";
    const diagnostics = analyze(source);
    expect(diagnostics.filter(item => item.code === "UBG029")).toHaveLength(3);
    expect(diagnostics.filter(item => item.code === "UBG030")).toHaveLength(1);
  });
  it("requires named field types in defineTypes while allowing named aliases and unrelated types", () => {
    const source = "type MethodT = { kind: string }; type Config = ReturnType<typeof defineTypes<{ Method: { kind: string }; Named: MethodT; Combined: MethodT & { extra: string }; Nested: Array<{ value: string }>; Mapped: { [K in 'x']: string } }>>; defineTypes<{ Other: ({ kind: string }) }>({}); type Outside = { value: { kind: string } };";
    expect(analyze(source).filter(item => item.code === "UBG020")).toHaveLength(5);
    const disabled = parseCleanCodePolicy('{\"requireDefineTypesFieldAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG020")).toEqual([]);
  });

  it("requires named VV field types through aliased and namespace imports", () => {
    const declarations = "declare module '@untrust/vv' { export function defineTypes<T>(value: T): T; }";
    const source = "import { defineTypes as defineValues } from '@untrust/vv'; import * as vv from '@untrust/vv'; type One = ReturnType<typeof defineValues<{ value: { kind: string } }>>; vv.defineTypes<{ value: { kind: string } }>({});";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBG020")).toHaveLength(2);
  });

  it("requires named runtime definitions in defineTypes, including aliases and wrapped values", () => {
    const declarations = "declare module '@untrust/vv' { export function defineTypes<T>(value: T): T; }";
    const source = "import { defineTypes as values } from '@untrust/vv'; import * as vv from '@untrust/vv'; const named: object = {}; const defs: { other: object } = { other: named }; values({ Inline: { archetype: 1 }, Wrapped: ({ archetype: 2 } as const), Built: make(), Named: named, Qualified: defs.other }); vv.defineTypes({ Another: { archetype: 3 } }); const grouped: object = { Inline: { archetype: 4 } }; values(grouped); const other: object = { Inline: { archetype: 1 } };";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBG020")).toHaveLength(5);
    const disabled = parseCleanCodePolicy('{\"requireDefineTypesFieldAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled, declarations).filter(item => item.code === "UBG020")).toEqual([]);
  });

  it("rejects bare flag identifiers without matching longer identifiers or string contents", () => {
    const source = "const flag: number = 1; const Flagship: number = flag; class Example { readonly Flag: number = 1; } const description: string = 'flag';";
    expect(analyze(source).filter(item => item.code === "UBG021")).toHaveLength(3);
    expect(analyze(source, parseCleanCodePolicy('{\"disallowBareFlagName\":false}', defaultPolicy)).filter(item => item.code === "UBG021")).toEqual([]);
  });

  it("rejects quoted flag property names but not ordinary string values", () => {
    const source = "interface Example { 'flag': number } const object: object = { 'flag': 1 }; const word: string = 'flag';";
    expect(analyze(source).filter(item => item.code === "UBG021")).toHaveLength(2);
  });

  it("rejects boolean fields, including aliases and optional fields, with a reviewed legacy escape hatch", () => {
    const reason = "The external legacy protocol requires this boolean field and changing its wire shape would break existing integrations; the boundary maps it to a domain state.";
    const source = "type Switch = boolean; enum Status { On = 'on', Off = 'off' } interface Example {\n enabled: boolean;\n optional?: Switch;\n state: Status;\n fixed: true;\n // UNTRUST-ALLOW-BOOLEAN: " + reason + "\n legacy: boolean;\n // UNTRUST-ALLOW-BOOLEAN: too short\n unsafe: boolean;\n } class State { readonly active: boolean = true; constructor(readonly visible: boolean) {} }";
    expect(analyze(source).filter(item => item.code === "UBG022")).toHaveLength(5);
    expect(analyze(source, parseCleanCodePolicy('{\"disallowBooleanFields\":false}', defaultPolicy)).filter(item => item.code === "UBG022")).toEqual([]);
  });

  it("defaults new clean-code switches to on and rejects invalid setting types", () => {
    const policy = parseCleanCodePolicy('{}', defaultPolicy);
    expect([policy.requireDefineTypesFieldAlias, policy.disallowBareFlagName, policy.disallowBooleanFields, policy.requireTestCaseModules, policy.requireTestsUnderTestDirectory, policy.requireTestOnlyTypesInsideTests, policy.requireTypeAliasSuffixT, policy.requireTypeScriptSources, policy.requireTestDirectoriesAdjacentToSource, policy.disallowStringLiteralVariableTypes, policy.disallowInlineLiteralUnionVariableTypes, policy.requireTopLevelImports]).toEqual([true, true, true, true, true, true, true, true, true, true, true, true]);
    for (const key of ['requireDefineTypesFieldAlias', 'disallowBareFlagName', 'disallowBooleanFields', 'requireTestCaseModules', 'requireTestsUnderTestDirectory', 'requireTestOnlyTypesInsideTests', 'requireTypeAliasSuffixT', 'requireTypeScriptSources', 'requireTestDirectoriesAdjacentToSource', 'disallowStringLiteralVariableTypes', 'disallowInlineLiteralUnionVariableTypes', 'requireTopLevelImports']) expect(() => parseCleanCodePolicy(JSON.stringify({ [key]: 'false' }), defaultPolicy)).toThrow();
  });

  it("rejects literal and inline literal-union variable annotations while accepting named aliases", () => {
    const source = "const host: '127.0.0.1' = '127.0.0.1'; let mode: 'a' | 'b' | 'c' = 'b'; type AbcEnumT = 'a' | 'b' | 'c'; let accepted: AbcEnumT = 'b'; const text: string = '127.0.0.1';";
    const diagnostics = analyze(source);
    expect(diagnostics.filter(item => item.code === "UBG033")).toHaveLength(1);
    expect(diagnostics.filter(item => item.code === "UBG034")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{"disallowStringLiteralVariableTypes":false,"disallowInlineLiteralUnionVariableTypes":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG033" || item.code === "UBG034")).toEqual([]);
  });

  it("rejects dynamic and non-top-level imports", () => {
    const source = "import { readFile } from 'node:fs'; async function load(): Promise<unknown> { return import('lazy-module'); } namespace Legacy { import path = require('node:path'); export const value: typeof path = path; } readFile;";
    expect(analyze(source).filter(item => item.code === "UBG035")).toHaveLength(2);
    const disabled = parseCleanCodePolicy('{"requireTopLevelImports":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG035")).toEqual([]);
  });

  it("rejects inline import types while accepting top-level type imports", () => {
    const inline = "type InlineServerT = import('ws').Server; const server: InlineServerT = createServer();";
    expect(analyze(inline).filter(item => item.code === "UBG035")).toHaveLength(1);
    const topLevel = "import type { Server } from 'ws'; const server: Server = createServer();";
    expect(analyze(topLevel).filter(item => item.code === "UBG035")).toEqual([]);
  });

  it("requires every test directory in the buildgates root to sit beside src", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-test-directories-"));
    directories.push(directory);
    fs.mkdirSync(path.join(directory, "server", "src"), { recursive: true });
    fs.mkdirSync(path.join(directory, "tests"));
    expect(analyzeTestDirectories(directory, defaultPolicy).filter(item => item.code === "UBG028")).toHaveLength(1);
    fs.mkdirSync(path.join(directory, "src"));
    expect(analyzeTestDirectories(directory, defaultPolicy).filter(item => item.code === "UBG028")).toEqual([]);
    const disabled = parseCleanCodePolicy('{\"requireTestDirectoriesAdjacentToSource\":false}', defaultPolicy);
    expect(analyzeTestDirectories(directory, disabled).filter(item => item.code === "UBG028")).toEqual([]);
  });

  it("requires JavaScript and MJS sources to be converted to TypeScript", () => {
    expect(analyzeJavaScript("export const value = 1;", "source.js").filter(item => item.code === "UBG027")).toHaveLength(1);
    expect(analyzeJavaScript("export const value = 1;", "source.mjs").filter(item => item.code === "UBG027")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"requireTypeScriptSources\":false}', defaultPolicy);
    expect(analyzeJavaScript("export const value = 1;", "source.mjs", disabled).filter(item => item.code === "UBG027")).toEqual([]);
  });

  it("requires the T suffix for type aliases and forbids it on non-alias type declarations", () => {
    const source = "type AllowedT = { value: string }; type MissingSuffix = string; interface RejectedT { value: string } class AlsoRejectedT {} enum EnumRejectedT { Value } interface Accepted { value: string }";
    expect(analyze(source).filter(item => item.code === "UBG026")).toHaveLength(4);
    const disabled = parseCleanCodePolicy('{\"requireTypeAliasSuffixT\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG026")).toEqual([]);
  });

  it("requires test-only interfaces and type aliases to be defined under tests", () => {
    const testOnly = analyzeTestOnlyType("export interface TestOnlyT { readonly value: string; }", "import type { TestOnlyT } from '../src/types'; export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, (value: TestOnlyT) => {}); }");
    expect(testOnly.filter(item => item.code === "UBG025")).toHaveLength(1);
    const shared = analyzeTestOnlyType("export interface SharedT { readonly value: string; } export const value: SharedT = { value: 'production' };", "import type { SharedT } from '../src/types'; export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, (value: SharedT) => {}); }");
    expect(shared.filter(item => item.code === "UBG025")).toEqual([]);
    const disabled = parseCleanCodePolicy('{\"requireTestOnlyTypesInsideTests\":false}', defaultPolicy);
    expect(analyzeTestOnlyType("export type TestOnlyT = string;", "import type { TestOnlyT } from '../src/types'; export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, (value: TestOnlyT) => {}); }", disabled).filter(item => item.code === "UBG025")).toEqual([]);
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
    expect(analyzeProgram(program, defaultPolicy).filter(item => item.code === "UBG025")).toEqual([]);
  });

  it("requires test files to be beneath a test or tests directory that is a sibling of src", () => {
    const source = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', text: 'A prompt.' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(source, "outside.case.ts").filter(item => item.code === "UBG024")).toHaveLength(1);
    expect(analyzeCase(source, "tests/nested.case.ts").filter(item => item.code === "UBG024")).toEqual([]);
    expect(analyzeCase(source, "test/nested.case.ts").filter(item => item.code === "UBG024")).toEqual([]);
    expect(analyzeCase(source, "src/tests/nested.case.ts").filter(item => item.code === "UBG024")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"requireTestsUnderTestDirectory\":false}', defaultPolicy);
    expect(analyzeCase(source, "outside.case.ts", disabled).filter(item => item.code === "UBG024")).toEqual([]);
  });

  it("requires one imported test case per case module with prompt provenance metadata", () => {
    const valid = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', history: [{ when: '2026/11/15 09:35', text: 'Add a test for this behavior.' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(valid).filter(item => item.code === "UBG023")).toEqual([]);
    const unavailable = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'unavailable', reason: 'The test predates prompt provenance.', history: [] } }; export const registerCase = (): void => { it(TEST_CASE_METADATA.title, () => {}); };";
    expect(analyzeCase(unavailable).filter(item => item.code === "UBG023")).toEqual([]);
    const history = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', old: 'Existing description', history: [{ when: '2026/11/15 09:35', text: 'Original request' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(history).filter(item => item.code === "UBG023")).toEqual([]);
    const invalidHistory = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', old: 'Existing description', history: [{ when: '', text: 'Original request' }] } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(invalidHistory).filter(item => item.code === "UBG023")).toHaveLength(1);
    const oldOnly = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available', old: 'Archived text only' } }; export function registerCase(): void { test(TEST_CASE_METADATA.title, () => {}); }";
    expect(analyzeCase(oldOnly).filter(item => item.code === "UBG023")).toHaveLength(1);
    expect(analyzeCase("test('direct case', () => {});", "diagram.test.ts").filter(item => item.code === "UBG023")).toHaveLength(1);
    const invalidCase = "export const TEST_CASE_METADATA = { title: 'case title', prompt: { availability: 'available' } }; export function registerCase(): void { test('different title', () => {}); test('another', () => {}); }";
    expect(analyzeCase(invalidCase).filter(item => item.code === "UBG023")).toHaveLength(1);
    expect(analyzeCase("export function registerCase(): void { test('case title', () => {}); }").filter(item => item.code === "UBG023")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"requireTestCaseModules\":false}', defaultPolicy);
    expect(analyzeCase("test('direct case', () => {});", "diagram.test.ts", disabled).filter(item => item.code === "UBG023")).toEqual([]);
  });
  it("requires aliases for ReturnType inside defineTypes type arguments", () => {
    const source = "type ResultT = ReturnType<typeof factory>; type Config = ReturnType<typeof defineTypes<{ A: { archetype: ReturnType<typeof factory>; nested: Array<ReturnType<typeof factory>> } }>>; defineTypes<{ B: ReturnType<typeof factory> }>({}); type Outside = ReturnType<typeof factory>; type Other = ReturnType<typeof other<{ x: ReturnType<typeof factory> }>>;";
    const errors = analyze(source).filter(item => item.code === "UBG019");
    expect(errors).toHaveLength(3);
    expect(errors.every(item => item.message.includes("type alias"))).toBe(true);
    const disabled = parseCleanCodePolicy('{\"requireDefineTypesReturnTypeAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG019")).toEqual([]);
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireDefineTypesReturnTypeAlias).toBe(true);
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireQualifiedTypeofAlias).toBe(true);
    expect(parseCleanCodePolicy('{\"requireQualifiedTypeofAlias\":false}', defaultPolicy).requireQualifiedTypeofAlias).toBe(false);
    expect(() => parseCleanCodePolicy('{\"requireDefineTypesReturnTypeAlias\":\"false\"}', defaultPolicy)).toThrow();
  });

  it("recognizes aliased and namespace defineTypes imports", () => {
    const declarations = "declare module '@untrust/vv' { export function defineTypes<T>(value: T): T; }";
    const source = "import { defineTypes as createValues } from '@untrust/vv'; import * as vv from '@untrust/vv'; type One = ReturnType<typeof createValues<{ value: ReturnType<typeof factory> }>>; type Two = ReturnType<typeof vv.defineTypes<{ value: ReturnType<typeof factory> }>>;";
    expect(analyze(source, defaultPolicy, declarations).filter(item => item.code === "UBG019")).toHaveLength(2);
  });
  it("requires direct aliases for qualified typeof type queries but permits runtime typeof", () => {
    const source = "declare const NS: { value: string; nested: { item: number } }; type Value = typeof NS.value; type Wrapped = (typeof NS.nested.item); type Bad = Readonly<typeof NS.value>; let value: typeof NS.value; function f(arg: typeof NS.nested.item): typeof NS.value { throw Error(); } const runtime: string = typeof NS.value; type Whole = typeof NS;";
    expect(analyze(source).filter(item => item.code === "UBG018")).toHaveLength(4);
    const disabled = parseCleanCodePolicy('{\"requireQualifiedTypeofAlias\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG018")).toEqual([]);
    expect(parseCleanCodePolicy('{}', defaultPolicy).requireQualifiedTypeofAlias).toBe(true);
    expect(() => parseCleanCodePolicy('{\"requireQualifiedTypeofAlias\":\"false\"}', defaultPolicy)).toThrow();
  });
  it("requires interface properties to occupy separate lines by default", () => {
    const diagnostics = analyze("interface Good {\n first: string;\n second?: number;\n method(): void;\n}\ninterface Bad { a: string; b: number; c: boolean }");
    const violations = diagnostics.filter(item => item.code === "UBG017");
    expect(violations).toHaveLength(2);
    expect(violations.map(item => item.message)).toEqual(["Interface and object members must each occupy a separate line.", "Interface and object members must each occupy a separate line."]);
  });

  it("handles multiline members in interfaces and object type literals", () => {
    const source = "interface Good {\n first: {\n   x: string;\n   y: number\n };\n second: number;\n method(): void;\n}\ninterface Bad { first: {\n  x: string;\n }; second: number }\ntype Other = {\n  a: string;\n  b: number\n };";
    expect(analyze(source).filter(item => item.code === "UBG017")).toHaveLength(4);
  });

  it("checks object literal and type literal members, including nested objects, independently", () => {
    const source = "const value: { first: string; second: number } = { first: 'x', second: 1 }; const nested: object = { first: { inner: 1, other: 2 }, last: 3 }; const okay: object = {\n first: 1,\n second: 2\n}; const [one, two]: number[] = [1, 2];";
    expect(analyze(source).filter(item => item.code === "UBG017")).toHaveLength(1);
    const disabled = parseCleanCodePolicy('{\"interfaceFieldPerLine\":false}', defaultPolicy);
    expect(analyze(source, disabled).filter(item => item.code === "UBG017")).toEqual([]);
  });

  it("allows one-line prompt history entries without exempting ordinary long objects", () => {
    const source = "export const TEST_CASE_METADATA = {\n  title: 'example',\n  prompt: {\n    availability: 'available',\n    old: 'previous',\n    history: [\n      { when: '2026/11/15 09:35', text: 'A deliberately long original prompt that stays on one line.' },\n    ],\n  },\n};\nconst ordinary: object = { first: 'A deliberately long value', second: 'Another long value' };";
    const findings = analyze(source).filter(item => item.code === "UBG017");
    expect(findings).toHaveLength(2);
    const multiline = source.replace("{ when: '2026/11/15 09:35', text: 'A deliberately long original prompt that stays on one line.' }", "{\n        when: '2026/11/15 09:35',\n        text: 'A deliberately long original prompt that stays on one line.'\n      }");
    expect(analyze(multiline).filter(item => item.code === "UBG017" && item.message.includes('prompt history'))).toHaveLength(1);
  });

  it("requires every first object member on a new line and two-space nested indentation", () => {
    const valid = "const data: {\n  one: string;\n  veryLongPropertyName: string;\n  anotherLongPropertyName: string\n} = {\n  one: 'x',\n  veryLongPropertyName: 'value',\n  anotherLongPropertyName: 'value'\n};";
    expect(analyze(valid).filter(item => item.code === "UBG017")).toEqual([]);
    const invalid = "const data: object = { first: 1,\n  nested: {\n    firstExtremelyLongPropertyName: 1,\n   secondExtremelyLongPropertyName: 2\n  },\n    misaligned: 3\n}; type Single = { aVeryLongPropertyNameThatMakesThisObjectExceedTheThreshold: string };";
    const errors = analyze(invalid).filter(item => item.code === "UBG017");
    expect(errors).toHaveLength(4);
    expect(errors.filter(item => item.message.includes("first object member"))).toHaveLength(2);
    expect(errors.filter(item => item.message.includes("indented"))).toHaveLength(2);
    const disabled = parseCleanCodePolicy('{\"interfaceFieldPerLine\":false}', defaultPolicy);
    expect(analyze(invalid, disabled).filter(item => item.code === "UBG017")).toEqual([]);
  });

  it("keeps short objects on one line and applies the 60-character limit without indentation", () => {
    const shortObject = `{ a: '${'x'.repeat(51)}' }`;
    expect(shortObject.length).toBe(60);
    const exactly = `function f() {\n        const item: object = ${shortObject};\n}`;
    expect(analyze(exactly).filter(item => item.code === "UBG017")).toEqual([]);
    const over = `const item: object = { a: '${'x'.repeat(52)}' };`;
    expect(analyze(over).filter(item => item.code === "UBG017")).toHaveLength(1);
    const split = "const bounds: object = {\n  minimum: 1,\n  maximum: 100\n};";
    expect(analyze(split).filter(item => item.code === "UBG017").map(item => item.message)).toEqual(["This object is 60 characters or shorter; keep it on one line. For longer objects, put each member on its own line."]);
    const inline = "const bounds: object = { minimum: 1, maximum: 100 };";
    expect(analyze(inline).filter(item => item.code === "UBG017")).toEqual([]);
    expect(analyze("type Empty = {\n};").filter(item => item.code === "UBG017")).toHaveLength(1);
    const withComment = "const bounds: object = {\n  // Keep this explanation with its field.\n  minimum: 1\n};";
    expect(analyze(withComment).filter(item => item.code === "UBG017")).toEqual([]);
  });

  it("reports the original multiline short union variant", () => {
    const source = fs.readFileSync(new URL("./fixtures/ubg017/test-flow-union-original.ts.txt", import.meta.url), "utf8");
    const findings = analyze(source).filter(item => item.code === "UBG017");
    expect(findings.length).toBeGreaterThan(0);
  });

  it("allows the recommended short-line formatting for union variants", () => {
    const source = fs.readFileSync(new URL("./fixtures/ubg017/test-flow-union-well-formatted.ts.txt", import.meta.url), "utf8");
    expect(analyze(source).filter(item => item.code === "UBG017")).toEqual([]);
  });

  it("rejects methods and other interface members sharing a line", () => {
    const source = "interface Repository { get(): string; update(value: string): void }\ninterface Mixed { value: string; run(): void; (value: string): void; new(): object; [key: string]: unknown }";
    expect(analyze(source).filter(item => item.code === "UBG017")).toHaveLength(5);
    expect(analyze(source, parseCleanCodePolicy('{\"interfaceFieldPerLine\":false}', defaultPolicy)).filter(item => item.code === "UBG017")).toEqual([]);
  });

  it("lets cleanCode.json disable or enable the interface field rule", () => {
    const source = "interface Example { a: string; b: number }";
    expect(analyze(source, parseCleanCodePolicy('{"interfaceFieldPerLine":false}', defaultPolicy)).filter(item => item.code === "UBG017")).toEqual([]);
    expect(analyze(source, parseCleanCodePolicy('{"interfaceFieldPerLine":true}', defaultPolicy)).filter(item => item.code === "UBG017")).toHaveLength(1);
    expect(parseCleanCodePolicy('{}', defaultPolicy).interfaceFieldPerLine).toBe(true);
    expect(() => parseCleanCodePolicy('{"interfaceFieldPerLine":"false"}', defaultPolicy)).toThrow();
  });

  it("loads cleanCode.json next to the project config when invoked through the CLI", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-clean-code-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true }, files: ["sample.ts"] }));
    fs.writeFileSync(path.join(directory, "sample.ts"), "interface Example { first: string; second: number }");
    const command = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json")], { encoding: "utf8" });
    expect(command().status).toBe(1);
    fs.writeFileSync(path.join(directory, "cleanCode.json"), '{"interfaceFieldPerLine":false}');
    expect(command().status).toBe(0);
    fs.writeFileSync(path.join(directory, "cleanCode.json"), '{"interfaceFieldPerLine":true}');
    expect(command().status).toBe(1);
    fs.writeFileSync(path.join(directory, "cleanCode.json"), '{"interfaceFieldPerLine":"false"}');
    expect(command().status).toBe(2);
  });

  it("applies both type-alias switches through cleanCode.json in the CLI", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-aliases-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ files: ["sample.ts"] }));
    fs.writeFileSync(path.join(directory, "sample.ts"), "declare const values: { item: string }; declare function defineTypes<T>(value: T): T; const value: typeof values.item = ''; type Example = ReturnType<typeof defineTypes<{ item: ReturnType<() => string> }>>;");
    const command = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json")], { encoding: "utf8" });
    const enabled = command();
    expect(enabled.status).toBe(1);
    expect(enabled.stderr).toContain("UBG018");
    expect(enabled.stderr).toContain("UBG019");
    fs.writeFileSync(path.join(directory, "cleanCode.json"), '{"interfaceFieldPerLine":false,"requireQualifiedTypeofAlias":false,"requireDefineTypesReturnTypeAlias":false,"requireTypeAliasSuffixT":false}');
    expect(command().status).toBe(0);
  });

  it("applies the three new clean-code switches through the CLI", () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "buildgates-states-"));
    directories.push(directory);
    fs.writeFileSync(path.join(directory, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true }, files: ["sample.ts"] }));
    fs.writeFileSync(path.join(directory, "sample.ts"), "declare function defineTypes<T>(value: T): T; type Config = ReturnType<typeof defineTypes<{ Value: { kind: string } }>>; interface Example { flag: boolean }");
    const command = (): ReturnType<typeof spawnSync> => spawnSync(process.execPath, [path.resolve("dist/cli.js"), "--project", path.join(directory, "tsconfig.json")], { encoding: "utf8" });
    const enabled = command();
    expect(enabled.status).toBe(1);
    for (const code of ["UBG020", "UBG021", "UBG022"]) expect(enabled.stderr).toContain(code);
    fs.writeFileSync(path.join(directory, "cleanCode.json"), '{"interfaceFieldPerLine":false,"requireDefineTypesFieldAlias":false,"disallowBareFlagName":false,"disallowBooleanFields":false,"requireTypeAliasSuffixT":false}');
    expect(command().status).toBe(0);
  });
  it("rejects null and undefined without a reviewed justification", () => {
    const diagnostics = analyze("const m_a = null; const m_b = undefined;");
    expect(diagnostics.filter(item => item.code === "UBG001")).toHaveLength(2);
  });

  it("allows a reviewed nullish exception and native private state", () => {
    const reason: string = "This legacy wire adapter immediately transforms the missing value into a validated explicit domain variant before it reaches application behavior.";
    const diagnostics: readonly GateDiagnostic[] = analyze("// UNTRUST-ALLOW-NULLISH: " + reason + "\nconst m_a: undefined = undefined;\nclass Example { #value = 1; }");
    expect(diagnostics).toEqual([]);
  });

  it("rejects dynamic ordinary object access but permits array indexing", () => {
    const diagnostics = analyze("const data: Record<string, number> = {}; const key = 'x'; data[key]; const values = [1]; values[0];");
    expect(diagnostics.filter(item => item.code === "UBG005")).toHaveLength(1);
  });

  it("rejects var and inferred const or let declarations", () => {
    const diagnostics = analyze("var oldStyle: number = 1; const inferred = 2; let changed = 3; const explicit: number = 4;");
    expect(diagnostics.filter(item => item.code === "UBG014")).toHaveLength(3);
  });

  it("requires variable annotations while prohibiting arrow-function return annotations", () => {
    const diagnostics = analyze("const accepted: (value: string) => number = (value: string) => value.length; const rejected: (value: string) => number = (value: string): number => value.length;");
    const errors = diagnostics.filter(item => item.code === "UBG014");
    expect(errors).toHaveLength(1);
    expect(errors[0]?.message).toContain("Arrow functions must not declare a return type");
  });

  it("requires try methods to return a chainable neverthrow result", () => {
    const declarations = "declare module 'neverthrow' { export type Result<T, E> = { readonly value: T | E }; export class ResultAsync<T, E> {} }";
    const accepted = analyze("import type { Result, ResultAsync } from 'neverthrow'; class Parser { tryParse(): Result<string, Error> { throw new Error('test'); } tryLoad(): ResultAsync<string, Error> { throw new Error('test'); } }", defaultPolicy, declarations);
    const rejected = analyze("class Parser { tryParse(): string { return 'raw'; } TryLoad() { return Promise.resolve('raw'); } }");
    expect(accepted.filter(item => item.code === "UBG016")).toEqual([]);
    expect(rejected.filter(item => item.code === "UBG016")).toHaveLength(2);
  });

  it("requires explicitly enabled nullability compiler options when configured", () => {
    const policy = parsePolicy(JSON.stringify({ requireStrictNullChecks: true, requireExactOptionalPropertyTypes: true }));
    const disabled = analyzeCompilerOptions("tsconfig.json", { strict: false, strictNullChecks: false, exactOptionalPropertyTypes: false }, policy);
    expect(disabled.filter(item => item.code === "UBG008")).toHaveLength(2);
    expect(analyzeCompilerOptions("tsconfig.json", { strict: true, exactOptionalPropertyTypes: true }, policy)).toEqual([]);
  });

  it("rejects object composition and configured imports before duplicate call diagnostics", () => {
    const policy = parsePolicy(JSON.stringify({
      forbiddenImports: [{ module: "blocked", message: "Use the approved adapter." }],
      forbiddenCalls: [{ symbol: "blocked.merge", message: "Use Map." }]
    }));
    const diagnostics = analyze("import * as blocked from 'blocked'; const merged = { ...input }; blocked.merge();", policy, "declare const input: object;");
    expect(diagnostics.map(item => item.code)).toContain("UBG004");
    expect(diagnostics.map(item => item.code)).toContain("UBG006");
    expect(diagnostics.map(item => item.code)).not.toContain("UBG003");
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
