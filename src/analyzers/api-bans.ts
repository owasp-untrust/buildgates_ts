import ts from "typescript";
import type { BuildGatesPolicy, ForbiddenImportRule } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { bindingFor, isIntrinsicIndexable, isStaticKey, matchingImportRule, report, type ImportBinding } from "./shared.js";

export function collectImportBindings(sourceFile: ts.SourceFile, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): Map<ts.Symbol, ImportBinding> {
  const bindings = new Map<ts.Symbol, ImportBinding>();
  const add = (identifier: ts.Identifier, moduleName: string, exportedName: string, forbidden: boolean): void => {
    const symbol = checker.getSymbolAtLocation(identifier);
    if (symbol !== undefined) bindings.set(symbol, { moduleName, exportedName, forbidden });
  };
  const walk = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const moduleName = node.moduleSpecifier.text;
      const rule = matchingImportRule(moduleName, sourceFile.fileName, policy.forbiddenImports);
      const forbidden: boolean = rule !== undefined && policy.forbidImports;
      if (forbidden && rule !== undefined) report(diagnostics, sourceFile, node.moduleSpecifier, GATE_CODES.api.forbiddenImport, "Import '" + moduleName + "' is forbidden: " + rule.message);
      const clause = node.importClause;
      if (clause?.name !== undefined) add(clause.name, moduleName, "default", forbidden);
      if (clause?.namedBindings !== undefined && ts.isNamespaceImport(clause.namedBindings)) add(clause.namedBindings.name, moduleName, "", forbidden);
      if (clause?.namedBindings !== undefined && ts.isNamedImports(clause.namedBindings)) {
        for (const element of clause.namedBindings.elements) add(element.name, moduleName, element.propertyName?.text ?? element.name.text, forbidden);
      }
    }
    ts.forEachChild(node, walk);
  };
  walk(sourceFile);
  return bindings;
}

export function analyzeCall(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isCallExpression(node)) return;
  const resolved = resolveCall(node.expression, checker, bindings);
  if (resolved?.forbiddenImport === true) return;
  const rule = policy.forbidCalls ? policy.forbiddenCalls.find(candidate => candidate.symbol === resolved?.symbol) : undefined;
  if (rule !== undefined) report(diagnostics, sourceFile, node.expression, GATE_CODES.api.forbiddenCall, "Call to '" + rule.symbol + "' is forbidden: " + rule.message);
  if (policy.disallowDynamicObjectAccess && resolved?.symbol === "Object.hasOwn" && node.arguments.length >= 2 && !isStaticKey(node.arguments[1]) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.arguments[0]), checker)) {
    report(diagnostics, sourceFile, node.arguments[1], GATE_CODES.security.dynamicObjectAccess, "Dynamic ordinary-object property checks can enable prototype pollution. Use Map.has() instead.");
  }
}

export function resolveCall(expression: ts.Expression, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): { symbol: string; forbiddenImport: boolean } | undefined {
  if (ts.isIdentifier(expression)) {
    const binding = bindingFor(expression, checker, bindings);
    return binding === undefined ? undefined : { symbol: binding.exportedName.length === 0 ? binding.moduleName : binding.moduleName + "." + binding.exportedName, forbiddenImport: binding.forbidden };
  }
  if (!ts.isPropertyAccessExpression(expression)) return undefined;
  if (ts.isIdentifier(expression.expression) && (expression.expression.text === "Object" || expression.expression.text === "Reflect")) return { symbol: expression.expression.text + "." + expression.name.text, forbiddenImport: false };
  if (ts.isIdentifier(expression.expression)) {
    const binding = bindingFor(expression.expression, checker, bindings);
    if (binding !== undefined) {
      const prefix = binding.exportedName.length === 0 ? binding.moduleName : binding.moduleName + "." + binding.exportedName;
      return { symbol: prefix + "." + expression.name.text, forbiddenImport: binding.forbidden };
    }
  }
  return undefined;
}
