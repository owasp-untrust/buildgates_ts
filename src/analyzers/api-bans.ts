import ts from "typescript";
import type { BuildGatesPolicy, ForbiddenCallRule, ForbiddenImportRule } from "../policy.js";
import { isGateEnabled } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { bindingFor, isIntrinsicIndexable, isStaticKey, matchingImportRule, report, type ImportBinding, type ImportStatusT } from "./shared.js";

export function collectImportBindings(sourceFile: ts.SourceFile, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): Map<ts.Symbol, ImportBinding> {
  const bindings: Map<ts.Symbol, ImportBinding> = new Map<ts.Symbol, ImportBinding>();
  visitImportSource(sourceFile, checker, policy, diagnostics, bindings);
  return bindings;
}

function visitImportSource(node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[], bindings: Map<ts.Symbol, ImportBinding>): void {
  if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
    const moduleName: string = node.moduleSpecifier.text;
    const rule: ForbiddenImportRule | undefined = matchingImportRule(moduleName, node.getSourceFile().fileName, policy.forbiddenImports);
    // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
    const forbidden: boolean = rule !== undefined && isGateEnabled(policy.forbidImports);
    // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
    if (forbidden && rule !== undefined) report(diagnostics, node.getSourceFile(), node.moduleSpecifier, GATE_CODES.api.forbiddenImport, "Import '" + moduleName + "' is forbidden: " + rule.message);
    const clause: ts.ImportClause | undefined = node.importClause;
    if (clause?.name !== undefined) addImportBinding(clause.name, moduleName, "default", forbidden, checker, bindings);
    if (clause?.namedBindings !== undefined && ts.isNamespaceImport(clause.namedBindings)) addImportBinding(clause.namedBindings.name, moduleName, "", forbidden, checker, bindings);
    if (clause?.namedBindings !== undefined && ts.isNamedImports(clause.namedBindings)) {
      for (const element of clause.namedBindings.elements) addImportBinding(element.name, moduleName, element.propertyName?.text ?? element.name.text, forbidden, checker, bindings);
    }
  }
  ts.forEachChild(node, (child: ts.Node): void => visitImportSource(child, checker, policy, diagnostics, bindings));
}

function addImportBinding(identifier: ts.Identifier, moduleName: string, exportedName: string, forbidden: boolean, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): void {
  const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(identifier);
  // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
  if (symbol === undefined) return;
  const status: ImportStatusT = forbidden ? "forbidden" : "allowed";
  const binding: ImportBinding = { moduleName, exportedName, status };
  bindings.set(symbol, binding);
}

export function analyzeCall(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isCallExpression(node)) return;
  const resolved: ResolvedCall | undefined = resolveCall(node.expression, checker, bindings);
  if (resolved?.importStatus === "forbidden") return;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const rule: ForbiddenCallRule | undefined = isGateEnabled(policy.forbidCalls)
    ? policy.forbiddenCalls.find((candidate: ForbiddenCallRule): boolean => candidate.symbol === resolved?.symbol)
    // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
    : undefined;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (rule !== undefined) report(diagnostics, sourceFile, node.expression, GATE_CODES.api.forbiddenCall, "Call to '" + rule.symbol + "' is forbidden: " + rule.message);
  if (isGateEnabled(policy.disallowDynamicObjectAccess) && resolved?.symbol === "Object.hasOwn" && node.arguments.length >= 2 && !isStaticKey(node.arguments[1]) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.arguments[0]), checker)) {
    report(diagnostics, sourceFile, node.arguments[1], GATE_CODES.security.dynamicObjectAccess, "Dynamic ordinary-object property checks can enable prototype pollution. Use Map.has() instead.");
  }
}

export interface ResolvedCall {
  readonly symbol: string;
  readonly importStatus: ImportStatusT;
}

export function resolveCall(expression: ts.Expression, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): ResolvedCall | undefined {
  if (ts.isIdentifier(expression)) {
    const binding: ImportBinding | undefined = bindingFor(expression, checker, bindings);

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (binding === undefined) return undefined;
    const symbol: string = binding.exportedName.length === 0 ? binding.moduleName : binding.moduleName + "." + binding.exportedName;
    return { symbol, importStatus: binding.status };
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (!ts.isPropertyAccessExpression(expression)) return undefined;
  if (ts.isIdentifier(expression.expression) && (expression.expression.text === "Object" || expression.expression.text === "Reflect")) {
    return {
      symbol: expression.expression.text + "." + expression.name.text,
      importStatus: "allowed"
    };
  }
  if (ts.isIdentifier(expression.expression)) {
    const binding: ImportBinding | undefined = bindingFor(expression.expression, checker, bindings);

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (binding !== undefined) {
      const prefix: string = binding.exportedName.length === 0 ? binding.moduleName : binding.moduleName + "." + binding.exportedName;
      return {
        symbol: prefix + "." + expression.name.text,
        importStatus: binding.status
      };
    }
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return undefined;
}
