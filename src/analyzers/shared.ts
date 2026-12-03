import path from "node:path";
import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { GATE_CODES, type GateCodeT, type GateDiagnostic } from "../diagnostic-codes.js";
import type { ForbiddenImportRule } from "../policy.js";

export interface ImportBinding {
  readonly moduleName: string;
  readonly exportedName: string;
  readonly status: ImportStatusT;
}

export type ImportStatusT = "allowed" | "forbidden";

export function visit(node: ts.Node, action: (node: ts.Node) => void): void {
  action(node);
  ts.forEachChild(node, child => visit(child, action));
}

export function bindingFor(identifier: ts.Identifier, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): ImportBinding | undefined {
  const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(identifier);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (symbol === undefined) return undefined;
  const target: ts.Symbol = (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
  return bindings.get(symbol) ?? bindings.get(target);
}

export function matchingImportRule(moduleName: string, fileName: string, rules: readonly ForbiddenImportRule[]): ForbiddenImportRule | undefined {
  return rules.find((rule: ForbiddenImportRule): boolean => rule.module === moduleName && !rule.allowPaths?.some((pattern: string): boolean => matchesPath(fileName, pattern)));
}

export function matchesPath(fileName: string, pattern: string): boolean {
  const normalized: string = fileName.split(path.sep).join("/");
  if (pattern.endsWith("/**")) return normalized.includes("/" + pattern.slice(0, -3) + "/");
  return normalized.endsWith("/" + pattern);
}

export function hasJustification(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy): boolean {
  return hasMarkedJustification(sourceFile, node, policy.nullishJustificationMarker, policy.minimumJustificationCharacters);
}

export function hasMarkedJustification(sourceFile: ts.SourceFile, node: ts.Node, marker: string, minimumLength: number): boolean {
  const line: number = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
  if (line === 0) return false;
  const previous: string = sourceFile.text.split(/\r?\n/)[line - 1].trim();
  if (!previous.startsWith("//")) return false;
  const text: string = previous.substring(2).trim();
  if (!text.startsWith(marker)) return false;
  return text.substring(marker.length).trim().length >= minimumLength;
}

export function isStaticKey(node: ts.Expression | undefined): boolean {
  return node !== undefined && (ts.isStringLiteral(node) || ts.isNumericLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node));
}

export function isIntrinsicIndexable(type: ts.Type, checker: ts.TypeChecker): boolean {
  if (checker.isArrayType(type) || checker.isTupleType(type) || (type.flags & ts.TypeFlags.StringLike) !== 0) return true;
  const name: string | undefined = type.getSymbol()?.getName();
  return name !== undefined && ["Uint8Array", "Uint16Array", "Uint32Array", "Int8Array", "Int16Array", "Int32Array", "Float32Array", "Float64Array"].includes(name);
}

export function propertyName(name: ts.PropertyName): string | undefined {

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) ? name.text : undefined;
}

export function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(node) && ts.getModifiers(node)?.some((modifier: ts.ModifierLike): boolean => modifier.kind === kind) === true;
}

export function report(diagnostics: GateDiagnostic[], sourceFile: ts.SourceFile, node: ts.Node, code: GateCodeT, message: string): void {
  const position: ts.LineAndCharacter = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  diagnostics.push({
    code,
    fileName: sourceFile.fileName,
    line: position.line + 1,
    column: position.character + 1,
    message
  });
}

export function compareDiagnostics(left: GateDiagnostic, right: GateDiagnostic): number {
  return left.fileName.localeCompare(right.fileName) || left.line - right.line || left.column - right.column || left.code.localeCompare(right.code);
}

export function configurationDiagnostic(configPath: string, message: string): GateDiagnostic {
  return {
    code: GATE_CODES.compiler.invalidConfiguration,
    fileName: configPath,
    line: 1,
    column: 1,
    message: "BuildGates configuration error: " + message
  };
}

export function logAndThrow(error: Error): never {
  console.error("BuildGates operation failed:", error);
  // UNTRUST-ALLOW-UNLOGGED-THROW: This throw preserves the original logged error and stack for the caller; the helper already wrote the full error to stderr immediately before rethrowing it.
  throw error;
}
