import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { isGateEnabled } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { hasMarkedJustification, report, visit } from "./shared.js";

export function analyzeFetch(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireLoggedFetch)) return;
  let target: ts.Node | undefined;
  if (ts.isIdentifier(node) && node.text === "fetch" && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) {
    const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(node);

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    const binding: ts.BindingElement | undefined = ts.isBindingElement(node.parent) ? node.parent : undefined;

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    const destructuring: ts.VariableDeclaration | undefined = binding !== undefined && ts.isObjectBindingPattern(binding.parent) && ts.isVariableDeclaration(binding.parent.parent) ? binding.parent.parent : undefined;
    const globalBinding: boolean = destructuring?.initializer !== undefined && ts.isIdentifier(destructuring.initializer) && ["globalThis", "window", "self"].includes(destructuring.initializer.text);
    if (globalBinding || symbol?.declarations?.some((declaration: ts.Declaration): boolean => declaration.getSourceFile().isDeclarationFile) === true) target = node;
  } else if (ts.isPropertyAccessExpression(node) && node.name.text === "fetch" && ts.isIdentifier(node.expression) && ["globalThis", "window", "self"].includes(node.expression.text)) target = node;
  else if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && ["globalThis", "window", "self"].includes(node.expression.text) && ts.isStringLiteral(node.argumentExpression) && node.argumentExpression.text === "fetch") target = node;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (target === undefined) return;
  let enclosing: ts.Node | undefined = target.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (enclosing !== undefined && !ts.isFunctionLike(enclosing)) enclosing = enclosing.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const inWrapper: boolean = enclosing !== undefined && ((ts.isFunctionDeclaration(enclosing) && enclosing.name?.text === "loggedFetch") || ((ts.isArrowFunction(enclosing) || ts.isFunctionExpression(enclosing)) && ts.isVariableDeclaration(enclosing.parent) && ts.isIdentifier(enclosing.parent.name) && enclosing.parent.name.text === "loggedFetch"));
  if (inWrapper && hasMarkedJustification(sourceFile, target, "UNTRUST-ALLOW-DIRECT-FETCH:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, target, GATE_CODES.logging.loggedFetch, "Use loggedFetch for HTTP requests so requests and their outcomes are logged.");
}

export function analyzeLogging(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (isGateEnabled(policy.requireLoggedThrows) && ts.isThrowStatement(node) && !isLoggedOriginalCatchRethrow(node) && !hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-UNLOGGED-THROW:", policy.minimumJustificationCharacters)) {
    report(diagnostics, sourceFile, node, GATE_CODES.logging.loggedThrows, "Use logAndThrow(error), or explain in a preceding UNTRUST-ALLOW-UNLOGGED-THROW comment why it is not logged here or where it was logged.");
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const promiseCatch: ts.Expression | undefined = ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "catch" ? node.arguments[0] : undefined;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const callback: ts.FunctionExpression | ts.ArrowFunction | undefined = promiseCatch !== undefined && (ts.isArrowFunction(promiseCatch) || ts.isFunctionExpression(promiseCatch)) ? promiseCatch : undefined;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (!isGateEnabled(policy.requireCatchFirstLogging) || (!ts.isCatchClause(node) && promiseCatch === undefined)) return;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (!ts.isCatchClause(node) && callback === undefined) {
    report(diagnostics, sourceFile, node, GATE_CODES.logging.catchFirst, "Use an inline catch callback that starts by logging the caught error.");
    return;
  }
  const variable: ts.BindingName | undefined = ts.isCatchClause(node) ? node.variableDeclaration?.name : callback?.parameters[0]?.name;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const first: ts.Statement | undefined = firstCatchStatement(node, callback);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (variable === undefined || !ts.isIdentifier(variable) || first === undefined || !ts.isExpressionStatement(first) || !ts.isCallExpression(first.expression)) {
    report(diagnostics, sourceFile, node, GATE_CODES.logging.catchFirst, "A catch must first log its caught error using log, warn, or error.");
    return;
  }
  const call: ts.CallExpression = first.expression;
  const method: string = calledMethodName(call.expression);
  let referencesError: boolean = false;
  for (const argument of call.arguments) visit(argument, child => { if (ts.isIdentifier(child) && child.text === variable.text) referencesError = true; });
  if (!isLoggingMethod(method) || !referencesError) {
    report(diagnostics, sourceFile, node, GATE_CODES.logging.catchFirst, "A catch must first log its caught error using log, warn, or error.");
  }
}

function isLoggedOriginalCatchRethrow(node: ts.ThrowStatement): boolean {
  if (!ts.isIdentifier(node.expression)) return false;
  let enclosing: ts.Node | undefined = node.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (enclosing !== undefined && !ts.isCatchClause(enclosing) && !ts.isFunctionLike(enclosing)) enclosing = enclosing.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (enclosing === undefined) return false;

  let errorName: string | undefined;
  let statements: ts.NodeArray<ts.Statement> | undefined;
  if (ts.isCatchClause(enclosing)) {
    const caughtName: ts.BindingName | undefined = enclosing.variableDeclaration?.name;

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (caughtName === undefined || !ts.isIdentifier(caughtName)) return false;
    errorName = caughtName.text;
    statements = enclosing.block.statements;
  } else {
    const callback: ts.Node = enclosing;
    if (!(ts.isArrowFunction(callback) || ts.isFunctionExpression(callback)) || !ts.isBlock(callback.body)) return false;
    const call: ts.Node = callback.parent;
    if (!ts.isCallExpression(call) || !ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== "catch" || call.arguments[0] !== callback) return false;
    const caughtName: ts.BindingName | undefined = callback.parameters[0]?.name;

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (caughtName === undefined || !ts.isIdentifier(caughtName)) return false;
    errorName = caughtName.text;
    statements = callback.body.statements;
  }


  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (node.expression.text !== errorName || statements === undefined || statements.length !== 2) return false;
  const first: ts.Statement | undefined = statements[0];
  const last: ts.Statement | undefined = statements[1];

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (first === undefined || last === undefined || !ts.isExpressionStatement(first) || !ts.isCallExpression(first.expression) || !ts.isThrowStatement(last) || last.expression !== node.expression) return false;
  const method: string = calledMethodName(first.expression.expression);
  let logsCaughtValue: boolean = false;
  for (const argument of first.expression.arguments) visit(argument, (child: ts.Node): void => { if (ts.isIdentifier(child) && child.text === errorName) logsCaughtValue = true; });
  return isLoggingMethod(method) && logsCaughtValue;
}

function firstCatchStatement(node: ts.Node, callback: ts.FunctionExpression | ts.ArrowFunction | undefined): ts.Statement | undefined {
  if (ts.isCatchClause(node)) return node.block.statements[0];
  // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
  if (callback !== undefined && ts.isBlock(callback.body)) return callback.body.statements[0];
  // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
  return undefined;
}

function calledMethodName(expression: ts.Expression): string {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text;
  return "";
}

function isLoggingMethod(method: string): boolean {
  return ["log", "warn", "error", "logError", "logWarning"].includes(method) || /^log[A-Z_]/.test(method);
}
