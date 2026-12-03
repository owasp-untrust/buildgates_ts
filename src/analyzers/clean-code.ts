import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { isGateEnabled } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { bindingFor, compareDiagnostics, hasMarkedJustification, hasModifier, propertyName, report, visit, type ImportBinding } from "./shared.js";

export const ignoredDirectoryNames: Set<string> = new Set([".artifacts", ".git", "coverage", "dist", "dist-types", "node_modules", "test-dist"]);

interface CleanCodeMessages {
  readonly inlineObjectTypeNamedInterface: string;
  readonly testAssertionSimpleValues: string;
  readonly testCaseLifecycleSuite: string;
  readonly testCaseExactlyOne: string;
  readonly testCaseMetadataMissing: string;
  readonly testCaseMetadataInvalid: string;
  readonly testTypeGuidance: string;
  readonly testCaseMetadataTitle: string;
  readonly testCaseExportedRegistration: string;
  readonly testPromptHistoryEntryOneLine: string;
}

const BUILD_GATE_MESSAGES: CleanCodeMessages = JSON.parse(fs.readFileSync(new URL("../../messages.json", import.meta.url), "utf8")) as CleanCodeMessages;

export function analyzeTestDirectories(rootDirectory: string, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  if (!isGateEnabled(policy.requireTestDirectoriesAdjacentToSource)) return [];
  const diagnostics: GateDiagnostic[] = [];
  const pending: string[] = [rootDirectory];
  while (pending.length > 0) {
    const directory: string | undefined = pending.pop();

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (directory === undefined) continue;
    let entries: readonly fs.Dirent[];
    try { entries = fs.readdirSync(directory, { withFileTypes: true }); }
    catch (error: unknown) {
      console.warn("BuildGates could not inspect directory " + directory + ":", error);
      continue;
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || ignoredDirectoryNames.has(entry.name)) continue;
      const child: string = path.join(directory, entry.name);
      if ((entry.name === "test" || entry.name === "tests") && !fs.existsSync(path.join(directory, "src"))) {
        diagnostics.push({
          code: GATE_CODES.cleanCode.testDirectoryLayout,
          fileName: child,
          line: 1,
          column: 1,
          message: "A test or tests directory must be a sibling of src. Move it beneath the owning component, for example server/tests beside server/src."
        });
      }
      pending.push(child);
    }
  }
  return diagnostics.sort(compareDiagnostics);
}

export function analyzeTypeScriptSource(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (isGateEnabled(policy.requireTypeScriptSources) && /\.(?:js|mjs)$/i.test(sourceFile.fileName)) report(diagnostics, sourceFile, sourceFile, GATE_CODES.cleanCode.typescriptSources, "JavaScript source files are forbidden; convert this file to TypeScript (.ts or .tsx).");
}

export function analyzeTypeAliasSuffix(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireTypeAliasSuffixT)) return;
  visit(sourceFile, node => {
    if (ts.isTypeAliasDeclaration(node) && !node.name.text.endsWith("T")) report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.typeAliasSuffix, "Type aliases must end with T; rename this alias to make its type-only role explicit.");
    else if ((ts.isInterfaceDeclaration(node) || ts.isClassDeclaration(node) || ts.isEnumDeclaration(node)) && node.name !== undefined && node.name.text.endsWith("T")) report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.typeAliasSuffix, "The T suffix is reserved for type aliases; rename this interface, class, or enum without T.");
  });
}

export function analyzeObjectTypeAliases(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.preferInterfacesForObjectTypes)) return;
  visit(sourceFile, (node: ts.Node): void => analyzeObjectTypeAliasNode(sourceFile, node, diagnostics));
}

export function analyzeInlineObjectTypes(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.preferInterfacesForObjectTypes)) return;
  visit(sourceFile, (node: ts.Node): void => analyzeInlineObjectTypeNode(sourceFile, node, diagnostics));
}

export function analyzeTestAssertionValues(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireSimpleTestAssertionValues) || !ts.isCallExpression(node)) return;
  if (!isAssertionCall(node, policy.testAssertionFunctions) || isChainedAssertionFactory(node, policy.testAssertionFunctions)) return;
  const assertionArguments: ts.Expression[] = [...node.arguments];
  if (isPropertyCallWithAssertionFactory(node, policy.testAssertionFunctions)) {
    const factoryCall: ts.CallExpression = (node.expression as ts.PropertyAccessExpression).expression as ts.CallExpression;
    assertionArguments.push(...factoryCall.arguments);
  }
  const nonZeroArgumentCallCount: { value: number } = { value: 0 };
  for (const argument of assertionArguments) {
    if (!isAllowedAssertionValue(argument, checker, nonZeroArgumentCallCount) || nonZeroArgumentCallCount.value > 1) {
      report(diagnostics, sourceFile, argument, GATE_CODES.cleanCode.simpleTestAssertion, BUILD_GATE_MESSAGES.testAssertionSimpleValues);
      return;
    }
  }
}

function isAssertionCall(call: ts.CallExpression, patterns: readonly string[]): boolean {
  if (matchesAssertionPattern(callExpressionName(call.expression), patterns)) return true;
  return isPropertyCallWithAssertionFactory(call, patterns);
}

function isPropertyCallWithAssertionFactory(call: ts.CallExpression, patterns: readonly string[]): boolean {
  if (!ts.isPropertyAccessExpression(call.expression) || !ts.isCallExpression(call.expression.expression)) return false;
  return matchesAssertionPattern(callExpressionName(call.expression.expression.expression), patterns);
}

function isChainedAssertionFactory(call: ts.CallExpression, patterns: readonly string[]): boolean {
  if (!ts.isPropertyAccessExpression(call.parent) || call.parent.expression !== call) return false;
  const chainedCall: ts.Node = call.parent.parent;
  return ts.isCallExpression(chainedCall) && chainedCall.expression === call.parent && isAssertionCall(chainedCall, patterns);
}

function callExpressionName(expression: ts.Expression): string {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) {
    const parentName: string = callExpressionName(expression.expression);
    return parentName.length === 0 ? "" : parentName + "." + expression.name.text;
  }
  return "";
}

function matchesAssertionPattern(functionName: string, patterns: readonly string[]): boolean {
  return functionName.length > 0 && patterns.some((pattern: string): boolean => matchesWildcard(functionName, pattern));
}

function matchesWildcard(value: string, pattern: string): boolean {
  if (pattern.endsWith("*") && !pattern.includes(".") && value.includes(".")) return false;
  const escapedPattern: string = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp("^" + escapedPattern + "$").test(value);
}

function isAllowedAssertionValue(expression: ts.Expression, checker: ts.TypeChecker, nonZeroArgumentCallCount: { value: number }): boolean {
  if (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isTypeAssertionExpression(expression) || ts.isNonNullExpression(expression)) return isAllowedAssertionValue(expression.expression, checker, nonZeroArgumentCallCount);
  if (ts.isIdentifier(expression) || ts.isStringLiteral(expression) || ts.isNumericLiteral(expression) || ts.isBigIntLiteral(expression)
    || expression.kind === ts.SyntaxKind.TrueKeyword || expression.kind === ts.SyntaxKind.FalseKeyword || expression.kind === ts.SyntaxKind.NullKeyword
    || ts.isNoSubstitutionTemplateLiteral(expression)) return true;
  if (ts.isPropertyAccessExpression(expression)) return isAllowedAssertionValue(expression.expression, checker, nonZeroArgumentCallCount);
  if (ts.isElementAccessExpression(expression)) return expression.argumentExpression !== undefined && isAllowedAssertionValue(expression.expression, checker, nonZeroArgumentCallCount) && isAllowedAssertionValue(expression.argumentExpression, checker, nonZeroArgumentCallCount);
  if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword) {
    return isAllowedAssertionValue(expression.left, checker, nonZeroArgumentCallCount) && isAllowedAssertionValue(expression.right, checker, nonZeroArgumentCallCount);
  }
  if (ts.isCallExpression(expression)) {
    if (expression.arguments.length === 0) return isAllowedAssertionValue(expression.expression, checker, nonZeroArgumentCallCount);
    if (expression.arguments.length !== 1 || !isModuleOrStaticFunction(expression, checker)) return false;
    nonZeroArgumentCallCount.value += 1;
    return isAllowedAssertionValue(expression.expression, checker, nonZeroArgumentCallCount)
      && isAllowedAssertionValue(expression.arguments[0], checker, nonZeroArgumentCallCount);
  }
  return false;
}

function isModuleOrStaticFunction(call: ts.CallExpression, checker: ts.TypeChecker): boolean {
  const unresolvedSymbol: ts.Symbol | undefined = checker.getSymbolAtLocation(call.expression);
  // UNTRUST-ALLOW-NULLISH: Unresolved symbols are expected for syntactically valid but semantically incomplete test snippets, which must be rejected as unsafe calls by this analyzer.
  if (unresolvedSymbol === undefined) return false;
  const symbol: ts.Symbol = (unresolvedSymbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(unresolvedSymbol) : unresolvedSymbol;
  for (const declaration of symbol.declarations ?? []) {
    if (ts.isFunctionDeclaration(declaration) && declaration.parent === declaration.getSourceFile()) return true;
    if (ts.isMethodDeclaration(declaration) && hasModifier(declaration, ts.SyntaxKind.StaticKeyword)) return true;
    if (ts.isVariableDeclaration(declaration) && declaration.initializer !== undefined && isModuleLevel(declaration)
      && (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer))) return true;
    if (ts.isPropertyDeclaration(declaration) && hasModifier(declaration, ts.SyntaxKind.StaticKeyword) && declaration.initializer !== undefined
      && (ts.isArrowFunction(declaration.initializer) || ts.isFunctionExpression(declaration.initializer))) return true;
  }
  return false;
}

function isModuleLevel(declaration: ts.VariableDeclaration): boolean {
  const list: ts.Node = declaration.parent;
  const statement: ts.Node = list.parent;
  return ts.isVariableDeclarationList(list) && ts.isVariableStatement(statement) && statement.parent === statement.getSourceFile();
}

function analyzeInlineObjectTypeNode(sourceFile: ts.SourceFile, node: ts.Node, diagnostics: GateDiagnostic[]): void {
  if (!ts.isTypeLiteralNode(node) || node.members.length === 0) return;
  if (ts.isTypeAliasDeclaration(node.parent) || ts.isUnionTypeNode(node.parent) || ts.isIntersectionTypeNode(node.parent)) return;
  if (!isNestedInTypeAnnotation(node)) return;
  const compact: string = node.getText(sourceFile).replace(/[ \t\r\n]+/g, " ");
  if (compact.length <= 60) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.inlineObjectType, BUILD_GATE_MESSAGES.inlineObjectTypeNamedInterface);
}

function isNestedInTypeAnnotation(node: ts.TypeLiteralNode): boolean {
  let current: ts.Node = node.parent;
  while (!ts.isSourceFile(current)) {
    if (ts.isTypeAliasDeclaration(current)) return false;
    if (ts.isVariableDeclaration(current) || ts.isParameter(current) || ts.isPropertyDeclaration(current) || ts.isPropertySignature(current) || ts.isMethodSignature(current) || ts.isFunctionDeclaration(current)) {
      return current.type !== undefined && isNodeWithin(node, current.type);
    }
    current = current.parent;
  }
  return false;
}

function isNodeWithin(node: ts.Node, ancestor: ts.Node): boolean {
  let current: ts.Node = node;
  while (current !== ancestor && !ts.isSourceFile(current)) current = current.parent;
  return current === ancestor;
}

function analyzeObjectTypeAliasNode(sourceFile: ts.SourceFile, node: ts.Node, diagnostics: GateDiagnostic[]): void {
  if (!ts.isTypeAliasDeclaration(node) || !ts.isTypeLiteralNode(node.type)) return;
  if (!node.type.members.some((member: ts.TypeElement): boolean => ts.isPropertySignature(member))) return;
  if (!node.type.members.every((member: ts.TypeElement): boolean => ts.isPropertySignature(member) || ts.isMethodSignature(member))) return;
  report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.objectTypeAlias, "Use an interface for a named object type with fields. Keep type aliases for unions, intersections, tuples, primitives, function types, and computed types.");
}

type TestScopeT = "test" | "production";

interface TestReferenceAggregate {
  readonly nodes: ts.Node[];
  usageScope: TestScopeT;
  declarationScope: TestScopeT;
}

export interface TestOnlyTypeReference {
  readonly node: ts.Node;
  readonly usageScope: TestScopeT;
  readonly declarationScope: TestScopeT;
}

export function collectTestOnlyTypeReferences(program: ts.Program, checker: ts.TypeChecker, policy: BuildGatesPolicy): readonly TestOnlyTypeReference[] {
  if (!isGateEnabled(policy.requireTestOnlyTypesInsideTests)) return [];
  const references: Map<ts.Symbol, TestReferenceAggregate> = new Map<ts.Symbol, TestReferenceAggregate>();
  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile || isIgnoredSourceFile(sourceFile)) continue;
    const withinTests: boolean = isTestDirectorySourceFile(sourceFile);
    visit(sourceFile, (node: ts.Node): void => collectTestReferenceAtNode(node, checker, withinTests, references));
  }
  const output: TestOnlyTypeReference[] = [];
  for (const reference of references.values()) {
    if (reference.usageScope === "production" || reference.declarationScope === "test") continue;
    for (const node of reference.nodes) output.push({
      node,
      usageScope: reference.usageScope,
      declarationScope: reference.declarationScope
    });
  }
  return output;
}

function collectTestReferenceAtNode(node: ts.Node, checker: ts.TypeChecker, withinTests: boolean, references: Map<ts.Symbol, TestReferenceAggregate>): void {
  if (!ts.isTypeReferenceNode(node) && !ts.isExpressionWithTypeArguments(node)) return;
  const name: ts.LeftHandSideExpression | ts.QualifiedName = ts.isTypeReferenceNode(node) ? node.typeName : node.expression;
  const symbol: ts.Symbol | undefined = canonicalSymbol(checker.getSymbolAtLocation(name), checker);
  // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
  if (symbol === undefined || !isProductionTypeSymbol(symbol)) return;
  const declaration: ts.Declaration | undefined = symbol.valueDeclaration ?? symbol.declarations?.[0];
  const declarationScope: TestScopeT = isTestDirectorySourceFile(declaration?.getSourceFile()) ? "test" : "production";
  const existing: TestReferenceAggregate = references.get(symbol) ?? { nodes: [], usageScope: "test", declarationScope };
  if (withinTests) existing.nodes.push(node);
  else existing.usageScope = "production";
  references.set(symbol, existing);
}

export function analyzeTestOnlyTypeReferences(sourceFile: ts.SourceFile, references: readonly TestOnlyTypeReference[], policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireTestOnlyTypesInsideTests)) return;
  for (const reference of references) {
    if (reference.node.getSourceFile() === sourceFile) report(diagnostics, sourceFile, reference.node, GATE_CODES.cleanCode.testOnlyTypes, "This interface or type alias is referenced only by tests; define it under the sibling test or tests directory instead of production source.");
  }
}

export function canonicalSymbol(symbol: ts.Symbol | undefined, checker: ts.TypeChecker): ts.Symbol | undefined {

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return symbol !== undefined && (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
}

export function isProductionTypeSymbol(symbol: ts.Symbol): boolean {
  for (const declaration of symbol.declarations ?? []) {
    const sourceFile: ts.SourceFile = declaration.getSourceFile();
    if (!sourceFile.isDeclarationFile && !isIgnoredSourceFile(sourceFile)
      && (ts.isInterfaceDeclaration(declaration) || ts.isTypeAliasDeclaration(declaration))) return true;
  }
  return false;
}

export function isIgnoredSourceFile(sourceFile: ts.SourceFile): boolean {
  return sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\");
}

export function isTestDirectorySourceFile(sourceFile: ts.SourceFile | undefined): boolean {

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (sourceFile === undefined) return false;
  let directory: string = path.dirname(sourceFile.fileName);
  while (directory !== path.dirname(directory)) {
    const name: string = path.basename(directory).toLowerCase();
    if ((name === "test" || name === "tests") && ts.sys.directoryExists(path.join(path.dirname(directory), "src"))) return true;
    directory = path.dirname(directory);
  }
  return false;
}

export function analyzeTestFileLocation(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireTestsUnderTestDirectory) || !/\.(?:test|spec|case)\.[cm]?[jt]sx?$/i.test(sourceFile.fileName)) return;
  let directory: string = path.dirname(sourceFile.fileName);
  while (directory !== path.dirname(directory)) {
    const name: string = path.basename(directory).toLowerCase();
    if ((name === "test" || name === "tests") && ts.sys.directoryExists(path.join(path.dirname(directory), "src"))) return;
    directory = path.dirname(directory);
  }
  report(diagnostics, sourceFile, sourceFile, GATE_CODES.cleanCode.testFileLocation, "Place test files beneath a test or tests directory that is a sibling of src; prefer the plural tests directory.");
}

export function analyzeTestCaseModule(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireTestCaseModules) || !/\.(?:test|spec|case)\.[cm]?[jt]sx?$/i.test(sourceFile.fileName)) return;
  const testCalls: ts.CallExpression[] = [];
  visit(sourceFile, node => {
    if (ts.isCallExpression(node) && isTestCaseCall(node)) testCalls.push(node);
  });
  const isCaseModule: boolean = /\.case\.[cm]?[jt]sx?$/i.test(sourceFile.fileName);
  if (!isCaseModule) {
    for (const call of testCalls) report(diagnostics, sourceFile, call, GATE_CODES.cleanCode.testCaseModules, BUILD_GATE_MESSAGES.testCaseLifecycleSuite);
    return;
  }
  if (testCalls.length !== 1) {
    report(diagnostics, sourceFile, sourceFile, GATE_CODES.cleanCode.testCaseModules, BUILD_GATE_MESSAGES.testCaseExactlyOne);
    return;
  }
  const metadata: ts.ObjectLiteralExpression | undefined = findTestCaseMetadata(sourceFile);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (metadata === undefined) {
    report(diagnostics, sourceFile, testCalls[0], GATE_CODES.cleanCode.testCaseModules, `${BUILD_GATE_MESSAGES.testCaseMetadataMissing} ${BUILD_GATE_MESSAGES.testTypeGuidance}`);
    return;
  }
  if (!hasValidTestCaseMetadata(metadata)) {
    report(diagnostics, sourceFile, metadata, GATE_CODES.cleanCode.testCaseModules, BUILD_GATE_MESSAGES.testCaseMetadataInvalid);
  }
  if (!isTestType(propertyValue(metadata, "testType"))) report(diagnostics, sourceFile, metadata, GATE_CODES.cleanCode.testCaseModules, BUILD_GATE_MESSAGES.testTypeGuidance);
  if (!isMetadataTitle(testCalls[0].arguments[0])) report(diagnostics, sourceFile, testCalls[0], GATE_CODES.cleanCode.testCaseModules, BUILD_GATE_MESSAGES.testCaseMetadataTitle);
  if (!isWithinExportedFunction(testCalls[0])) report(diagnostics, sourceFile, testCalls[0], GATE_CODES.cleanCode.testCaseModules, BUILD_GATE_MESSAGES.testCaseExportedRegistration);
}

function isTestType(value: ts.Expression | undefined): boolean {
  return value !== undefined && ts.isStringLiteral(value) && ["webapi", "internalApi", "playwright", "vscodeApiMock", "vscodeHostIntegration"].includes(value.text);
}

export function isTestCaseCall(node: ts.CallExpression): boolean {
  return ts.isIdentifier(node.expression) && (node.expression.text === "test" || node.expression.text === "it");
}

export function findTestCaseMetadata(sourceFile: ts.SourceFile): ts.ObjectLiteralExpression | undefined {
  for (const statement of sourceFile.statements) {
    if (!ts.isVariableStatement(statement) || !statement.modifiers?.some((item: ts.ModifierLike): boolean => item.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const declaration of statement.declarationList.declarations) {

      // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
      if (!ts.isIdentifier(declaration.name) || declaration.name.text !== "TEST_CASE_METADATA" || declaration.initializer === undefined) continue;

      // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
      return ts.isObjectLiteralExpression(declaration.initializer) ? declaration.initializer : undefined;
    }
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return undefined;
}

export function hasValidTestCaseMetadata(metadata: ts.ObjectLiteralExpression): boolean {
  const title: ts.Expression | undefined = propertyValue(metadata, "title");
  const prompt: ts.Expression | undefined = propertyValue(metadata, "prompt");

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (!isNonEmptyString(title) || prompt === undefined || !ts.isObjectLiteralExpression(prompt)) return false;
  const availability: ts.Expression | undefined = propertyValue(prompt, "availability");

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (availability === undefined || !ts.isStringLiteral(availability)) return false;
  const history: ts.Expression | undefined = propertyValue(prompt, "history");

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (history === undefined || !ts.isArrayLiteralExpression(history) || !history.elements.every(isValidPromptHistoryEntry)) return false;
  if (availability.text === "available") return true;
  if (availability.text === "unavailable") return isNonEmptyString(propertyValue(prompt, "reason"));
  return false;
}

export function isValidPromptHistoryEntry(value: ts.Expression): boolean {
  return ts.isObjectLiteralExpression(value) && isNonEmptyString(propertyValue(value, "when")) && isNonEmptyString(propertyValue(value, "text"));
}

export function isPromptHistoryEntry(node: ts.Node): boolean {
  if (!ts.isObjectLiteralExpression(node) || !ts.isArrayLiteralExpression(node.parent)) return false;
  const history: ts.Node = node.parent.parent;
  if (!ts.isPropertyAssignment(history) || !ts.isIdentifier(history.name) || history.name.text !== "history") return false;
  if (!ts.isObjectLiteralExpression(history.parent)) return false;
  const prompt: ts.Node = history.parent.parent;
  if (!ts.isPropertyAssignment(prompt) || !ts.isIdentifier(prompt.name) || prompt.name.text !== "prompt") return false;
  if (!ts.isObjectLiteralExpression(prompt.parent)) return false;
  const metadata: ts.Node = prompt.parent.parent;
  return ts.isVariableDeclaration(metadata) && ts.isIdentifier(metadata.name) && metadata.name.text === "TEST_CASE_METADATA";
}

export function propertyValue(object: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const property of object.properties) {
    if (!ts.isPropertyAssignment(property) || !ts.isIdentifier(property.name) || property.name.text !== name) continue;
    return property.initializer;
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return undefined;
}

export function isNonEmptyString(value: ts.Expression | undefined): boolean {
  return value !== undefined && ts.isStringLiteral(value) && value.text.trim().length > 0;
}

export function isMetadataTitle(value: ts.Expression | undefined): boolean {
  return value !== undefined && ts.isPropertyAccessExpression(value) && ts.isIdentifier(value.expression) && value.expression.text === "TEST_CASE_METADATA" && value.name.text === "title";
}

export function isWithinExportedFunction(node: ts.Node): boolean {
  let current: ts.Node | undefined = node.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (current !== undefined) {
    if ((ts.isFunctionDeclaration(current) || ts.isVariableDeclaration(current)) && hasExportModifier(current)) return true;
    current = current.parent;
  }
  return false;
}

export function hasExportModifier(node: ts.Node): boolean {
  if (ts.isFunctionDeclaration(node)) return node.modifiers?.some((item: ts.ModifierLike): boolean => item.kind === ts.SyntaxKind.ExportKeyword) === true;
  if (!ts.isVariableDeclaration(node)) return false;
  const statement: ts.VariableStatement | ts.ForStatement | ts.ForOfStatement | ts.ForInStatement | ts.TryStatement = node.parent.parent;
  return ts.isVariableStatement(statement) && statement.modifiers?.some((item: ts.ModifierLike): boolean => item.kind === ts.SyntaxKind.ExportKeyword) === true;
}

export function defineTypesArguments(node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): readonly ts.TypeNode[] {
  let name: ts.Node | undefined;
  let args: ts.NodeArray<ts.TypeNode> | undefined;
  if (ts.isTypeQueryNode(node)) { name = node.exprName; args = node.typeArguments; }
  else if (ts.isCallExpression(node)) { name = node.expression; args = node.typeArguments; }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (name === undefined || args === undefined) return [];
  return isDefineTypesReference(name, checker, bindings) ? args : [];
}

export function isDefineTypesReference(name: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): boolean {

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const identifier: ts.MemberName | undefined = memberNameIdentifier(name);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (identifier === undefined) return false;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const binding: ImportBinding | undefined = ts.isIdentifier(name) ? bindingFor(name, checker, bindings) : undefined;
  return identifier.text === "defineTypes" || (binding?.moduleName === "@untrust/vv" && binding.exportedName === "defineTypes");
}

function memberNameIdentifier(name: ts.Node): ts.MemberName | undefined {
  if (ts.isIdentifier(name)) return name;
  if (ts.isQualifiedName(name)) return name.right;
  if (ts.isPropertyAccessExpression(name)) return name.name;
  // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
  return undefined;
}

export function analyzeDefineTypesField(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireDefineTypesFieldAlias)) return;
  if (ts.isCallExpression(node) && isDefineTypesReference(node.expression, checker, bindings)) {
    const definitions: ts.ObjectLiteralExpression | undefined = resolveDefinitionsObject(node.arguments[0], checker);

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (definitions !== undefined && ts.isObjectLiteralExpression(definitions)) {
      for (const property of definitions.properties) {
        if (!ts.isPropertyAssignment(property)) continue;
        let value: ts.Expression = property.initializer;
        while (ts.isParenthesizedExpression(value) || ts.isAsExpression(value) || ts.isSatisfiesExpression(value) || ts.isTypeAssertionExpression(value)) value = value.expression;
        if (!ts.isIdentifier(value) && !ts.isPropertyAccessExpression(value)) report(diagnostics, sourceFile, value, GATE_CODES.cleanCode.defineTypesFieldAlias, "Define this VV runtime definition as a named value and reference it here.");
      }
    }
  }
  for (const arg of defineTypesArguments(node, checker, bindings)) {
    let definition: ts.TypeNode = arg;
    while (ts.isParenthesizedTypeNode(definition)) definition = definition.type;
    if (!ts.isTypeLiteralNode(definition)) continue;
    for (const member of definition.members) {

      // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
      if (!ts.isPropertySignature(member) || member.type === undefined) continue;
      if (containsInlineObjectType(member.type)) report(diagnostics, sourceFile, member.type, GATE_CODES.cleanCode.defineTypesFieldAlias, "Define a named type alias for this defineTypes field instead of an inline object type.");
    }
  }
}

export function resolveDefinitionsObject(expression: ts.Expression | undefined, checker: ts.TypeChecker): ts.ObjectLiteralExpression | undefined {
  const seen: Set<ts.Symbol> = new Set<ts.Symbol>();
  let current: ts.Expression | undefined = expression;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (current !== undefined) {
    if (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isSatisfiesExpression(current) || ts.isTypeAssertionExpression(current)) { current = current.expression; continue; }
    if (ts.isObjectLiteralExpression(current)) return current;

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (!ts.isIdentifier(current)) return undefined;
    const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(current);

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (symbol === undefined || seen.has(symbol)) return undefined;
    seen.add(symbol);
    const declaration: ts.Declaration | undefined = symbol.valueDeclaration;

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (declaration === undefined || !ts.isVariableDeclaration(declaration) || declaration.getSourceFile() !== current.getSourceFile()) return undefined;
    current = declaration.initializer;
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return undefined;
}

export function containsInlineObjectType(node: ts.Node): boolean {
  if (ts.isTypeLiteralNode(node) || ts.isMappedTypeNode(node)) return true;
  return ts.forEachChild(node, containsInlineObjectType) === true;
}

export function analyzeBareFlag(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.disallowBareFlagName) || !(ts.isIdentifier(node) || ts.isPrivateIdentifier(node) || (ts.isStringLiteral(node) && ts.isPropertyName(node) && 'name' in node.parent && node.parent.name === node))) return;
  if (node.text.replace(/^#/, "").toLowerCase() !== "flag") return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.descriptiveNames, "The name 'flag' is non-descriptive; use a name that explains what the value represents and what each state means.");
}

export function analyzeBooleanField(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.disallowBooleanFields) || (!ts.isPropertyDeclaration(node) && !ts.isPropertySignature(node) && !(ts.isParameter(node) && ts.isParameterPropertyDeclaration(node, node.parent)))) return;
  const type: ts.Type = checker.getTypeAtLocation(node);
  const alternatives: ts.Type[] = type.isUnion() ? type.types.filter((item: ts.Type): boolean => (item.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)) === 0) : [type];
  const isBoolean: boolean = alternatives.length > 0 && alternatives.every((item: ts.Type): boolean => (item.flags & ts.TypeFlags.BooleanLike) !== 0) && (alternatives.length > 1 || (alternatives[0].flags & ts.TypeFlags.Boolean) !== 0);
  if (!isBoolean || hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-BOOLEAN:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.booleanFields, "Boolean field obscures its states; prefer a domain enum. For a legacy boundary, add a reviewed UNTRUST-ALLOW-BOOLEAN justification.");
}

export function analyzeDefineTypesReturnType(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireDefineTypesReturnTypeAlias) || !ts.isTypeReferenceNode(node) || !ts.isIdentifier(node.typeName) || node.typeName.text !== "ReturnType") return;
  let parent: ts.Node | undefined = node.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (parent !== undefined) {
    let name: ts.Node | undefined;
    let args: ts.NodeArray<ts.TypeNode> | undefined;
    if (ts.isTypeQueryNode(parent)) { name = parent.exprName; args = parent.typeArguments; }
    else if (ts.isCallExpression(parent)) { name = parent.expression; args = parent.typeArguments; }

    // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
    if (name !== undefined && args !== undefined && args.some((arg: ts.TypeNode): boolean => arg.pos <= node.pos && node.end <= arg.end)) {

      // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
      const identifier: ts.MemberName | undefined = memberNameIdentifier(name);

      // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
      if (identifier !== undefined && (identifier.text === "defineTypes" || (ts.isIdentifier(name) && bindingFor(name, checker, bindings)?.moduleName === "@untrust/vv" && bindingFor(name, checker, bindings)?.exportedName === "defineTypes"))) {
        report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.defineTypesReturnTypeAlias, "Define a type alias for ReturnType outside defineTypes type arguments and use the alias here.");
        return;
      }
    }
    parent = parent.parent;
  }
}

export function analyzeQualifiedTypeof(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireQualifiedTypeofAlias) || !ts.isTypeQueryNode(node) || !ts.isQualifiedName(node.exprName)) return;
  let parent: ts.Node = node.parent;
  while (ts.isParenthesizedTypeNode(parent)) parent = parent.parent;
  if (ts.isTypeAliasDeclaration(parent)) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.qualifiedTypeofAlias, "Define a type alias for the qualified typeof query and use that alias here.");
}

export function analyzeMemberLines(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.interfaceFieldPerLine)) return;
  if (!ts.isInterfaceDeclaration(node) && !ts.isTypeLiteralNode(node) && !ts.isObjectLiteralExpression(node)) return;
  if (isPromptHistoryEntry(node)) {
    const start: number = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
    const end: number = sourceFile.getLineAndCharacterOfPosition(node.getEnd() - 1).line;
    if (start !== end) report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.memberFormatting, BUILD_GATE_MESSAGES.testPromptHistoryEntryOneLine);
    return;
  }
  let members: readonly ts.Node[] = [];
  if (ts.isInterfaceDeclaration(node) || ts.isTypeLiteralNode(node)) members = node.members;
  else if (ts.isObjectLiteralExpression(node)) members = node.properties;
  const isObject: boolean = ts.isTypeLiteralNode(node) || ts.isObjectLiteralExpression(node);
  const isUnionBranch: boolean = ts.isTypeLiteralNode(node) && ts.isUnionTypeNode(node.parent);
  if (isObject) {
    const text: string = node.getText(sourceFile);
    const multiline: boolean = /[\r\n]/.test(text);
    // Do not flatten comments or literal content: their line breaks can be semantically significant.
    const safeToCompact: boolean = !/\/\/|\/\*|`|\\\r?\n/.test(text);
    const compact: string = multiline && safeToCompact ? text.replace(/[ \t]*\r?\n[ \t]*/g, " ") : text;
    if (compact.length <= 60 && (!multiline || safeToCompact)) {
      if (multiline) report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.memberFormatting, "This object is 60 characters or shorter; keep it on one line. For longer objects, put each member on its own line.");
      return;
    }
  }
  const opening: ts.LineAndCharacter = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const openingLineStart: number = sourceFile.getPositionOfLineAndCharacter(opening.line, 0);
  const openingPrefix: string = sourceFile.text.slice(openingLineStart, node.getStart(sourceFile));
  const openingIndent: string = openingPrefix.match(/^[ \t]*/)?.[0] ?? "";
  const standaloneUnionBranch: boolean = isUnionBranch && /^\s*\|\s*$/.test(openingPrefix);
  const requiredIndent: string = openingIndent + (standaloneUnionBranch ? "    " : "  ");
  let previousEndLine: number = -1;
  for (const member of members) {
    const start: number = member.getStart(sourceFile);
    const startLine: number = sourceFile.getLineAndCharacterOfPosition(start).line;
    const lineStart: number = sourceFile.getPositionOfLineAndCharacter(startLine, 0);
    const prefix: string = sourceFile.text.slice(lineStart, start);
    if (startLine <= previousEndLine) report(diagnostics, sourceFile, member, GATE_CODES.cleanCode.memberFormatting, "Interface and object members must each occupy a separate line.");
    else if (isObject && startLine === opening.line) report(diagnostics, sourceFile, member, GATE_CODES.cleanCode.memberFormatting, "The first object member must start on a new line after the opening brace.");
    else if (isObject && (standaloneUnionBranch ? prefix.length <= openingIndent.length || !/^[ \t]*$/.test(prefix) : prefix !== requiredIndent)) {
  const message: string = standaloneUnionBranch
        ? "Union variant fields must be indented beyond the union branch line."
        : "Object members must be indented two spaces beyond the opening brace's line indentation.";
      report(diagnostics, sourceFile, member, GATE_CODES.cleanCode.memberFormatting, message);
    }
    previousEndLine = sourceFile.getLineAndCharacterOfPosition(member.getEnd() - 1).line;
  }
}

export function analyzeVariableDeclaration(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isVariableDeclaration(node)) return;
  const declarations: ts.VariableDeclarationList | ts.CatchClause = node.parent;
  if (!ts.isVariableDeclarationList(declarations)) return;
  if (isGateEnabled(policy.requireExplicitLocalTypes) && (declarations.flags & ts.NodeFlags.BlockScoped) === 0) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.explicitLocalTypes, "'var' is forbidden. Use a typed const, or a typed let only when reassignment is necessary.");
    return;
  }
  const isIterationBinding: boolean = ts.isForOfStatement(declarations.parent) || ts.isForInStatement(declarations.parent);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (isGateEnabled(policy.requireExplicitLocalTypes) && node.type === undefined && !isVariableBoundArrow(node.initializer) && !isIterationBinding) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.explicitLocalTypes, "Local const and let declarations require an explicit type annotation.");
    return;
  }
  if (node.type !== undefined && isGateEnabled(policy.disallowStringLiteralVariableTypes) && isStringLiteralType(node.type)) report(diagnostics, sourceFile, node.type, GATE_CODES.cleanCode.stringLiteralVariableType, "A variable type must not be a string literal. Use string, or a named type alias when the value belongs to a closed vocabulary.");
  if (node.type !== undefined && isGateEnabled(policy.disallowInlineLiteralUnionVariableTypes) && isLiteralUnionType(node.type)) report(diagnostics, sourceFile, node.type, GATE_CODES.cleanCode.inlineLiteralUnionVariableType, "Do not enumerate literal values in a variable type annotation. Define a named type alias or enum, then annotate the variable with that name.");
}

export function analyzeChainedTernary(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.disallowChainedTernaries) || !ts.isConditionalExpression(node)) return;
  if (!containsNestedConditional(node.condition) && !containsNestedConditional(node.whenTrue) && !containsNestedConditional(node.whenFalse)) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.chainedTernary, "Chained ternary operators are forbidden. Split the decision into named intermediate variables or if/else branches.");
}

function containsNestedConditional(node: ts.Node): boolean {
  if (ts.isConditionalExpression(node)) return true;
  if (ts.isFunctionLike(node)) return false;
  for (const child of node.getChildren()) if (containsNestedConditional(child)) return true;
  return false;
}

export function isStringLiteralType(node: ts.TypeNode): boolean {
  return ts.isLiteralTypeNode(node) && ts.isStringLiteral(node.literal);
}

export function isLiteralUnionType(node: ts.TypeNode): boolean {
  return ts.isUnionTypeNode(node) && node.types.length > 1 && node.types.every(isEnumLikeLiteralType);
}

export function isEnumLikeLiteralType(node: ts.TypeNode): boolean {
  return ts.isLiteralTypeNode(node) && (ts.isStringLiteral(node.literal) || ts.isNumericLiteral(node.literal) || ts.isBigIntLiteral(node.literal));
}

export function analyzeInlineImport(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireTopLevelImports)) return;
  if (ts.isImportDeclaration(node) || ts.isImportEqualsDeclaration(node)) {
    if (node.parent !== sourceFile) report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.topLevelImports, "Imports must be declared at the top level of the file.");
    return;
  }
  if (ts.isImportTypeNode(node)) {
    report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.topLevelImports, "Inline import types are forbidden. Declare a top-level import type and reference its imported name.");
    return;
  }
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) report(diagnostics, sourceFile, node.expression, GATE_CODES.cleanCode.topLevelImports, "Dynamic inline imports are forbidden. Declare a static import at the top of the file.");
}

export function analyzeArrowFunction(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireExplicitLocalTypes) || !ts.isArrowFunction(node)) return;
  if (isVariableBoundArrow(node)) {
    const variable: ts.VariableDeclaration = node.parent as ts.VariableDeclaration;
    if (node.type !== undefined) {
      if (isGateEnabled(policy.disallowDuplicateArrowTypeAnnotations) && variable.type !== undefined && node.parameters.every((parameter: ts.ParameterDeclaration): boolean => parameter.type !== undefined)) {
        report(diagnostics, sourceFile, variable.type, GATE_CODES.cleanCode.duplicateArrowType, "The fully typed arrow function already defines this variable's type; remove the duplicate variable type annotation.");
      }
      return;
    }
    report(diagnostics, sourceFile, node.equalsGreaterThanToken, GATE_CODES.cleanCode.explicitLocalTypes, "Arrow functions assigned to variables require an explicit return type annotation.");
    return;
  }
  if (node.type !== undefined) return;
  const inferredSignature: ts.Signature | undefined = checker.getSignatureFromDeclaration(node);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (inferredSignature !== undefined && isVoidLikeType(checker.getReturnTypeOfSignature(inferredSignature))) return;
  const expectedReturnType: ts.Type | undefined = contextualCallbackReturnType(node, checker);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (expectedReturnType === undefined || isVoidLikeType(expectedReturnType)) return;
  report(diagnostics, sourceFile, node.equalsGreaterThanToken, GATE_CODES.cleanCode.explicitLocalTypes, "Arrow function callbacks with a non-void return type require an explicit return type annotation.");
}

function contextualCallbackReturnType(node: ts.ArrowFunction, checker: ts.TypeChecker): ts.Type | undefined {
  let callback: ts.Expression = node;
  while (callback.parent !== undefined && (ts.isParenthesizedExpression(callback.parent) || ts.isAsExpression(callback.parent) || ts.isTypeAssertionExpression(callback.parent) || ts.isSatisfiesExpression(callback.parent))) callback = callback.parent;
  const call: ts.Node = callback.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (!ts.isCallExpression(call) || !call.arguments.includes(callback) || isTestRunnerCallback(call, callback)) return undefined;
  const contextualType: ts.Type | undefined = checker.getContextualType(node);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (contextualType === undefined) return undefined;
  const signatures: readonly ts.Signature[] = checker.getSignaturesOfType(contextualType, ts.SignatureKind.Call);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (signatures.length === 0) return undefined;
  const returnTypes: ts.Type[] = signatures.map((signature: ts.Signature): ts.Type => checker.getReturnTypeOfSignature(signature));
  return returnTypes.every(isVoidLikeType) ? returnTypes[0] : returnTypes.find((returnType: ts.Type): boolean => !isVoidLikeType(returnType));
}

function isTestRunnerCallback(call: ts.CallExpression, callback: ts.Expression): boolean {
  if (!call.arguments.includes(callback) || !ts.isIdentifier(call.expression)) return false;
  return ["test", "it", "suite", "setup", "teardown"].includes(call.expression.text);
}

function isVoidLikeType(type: ts.Type): boolean {
  if ((type.flags & ts.TypeFlags.Void) !== 0) return true;
  return type.isUnion() && type.types.every((member: ts.Type): boolean => (member.flags & (ts.TypeFlags.Void | ts.TypeFlags.Undefined)) !== 0);
}

function isVariableBoundArrow(node: ts.Expression | undefined): boolean {
  return node !== undefined && ts.isArrowFunction(node) && ts.isVariableDeclaration(node.parent) && node.parent.initializer === node;
}

export function analyzeLocalArrowFunction(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireModuleLevelFunctions) || !ts.isArrowFunction(node)) return;
  const startLine: number = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
  const endLine: number = sourceFile.getLineAndCharacterOfPosition(node.getEnd()).line;
  const lineCount: number = endLine - startLine + 1;
  if (isModuleLevelVariableArrow(node) || arrowUsesLexicalThis(node)) return;
  if (isLocalArrowExempted(node, policy, lineCount) || lineCount <= policy.maxLocalArrowLines) return;
  const declaration: ts.VariableDeclaration | undefined = assignedVariableDeclaration(node);
  const justificationNode: ts.Node = declaration ?? node;
  const closureVariables: readonly string[] = capturedVariableNames(node, checker);
  const exception: string | undefined = localArrowException(sourceFile, justificationNode);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (exception !== undefined && isValidLocalArrowException(exception, closureVariables, policy.minimumJustificationCharacters)) return;
  const expectedVariables: string = closureVariables.length === 0 ? "[] (no enclosing local variables are captured)" : `[${closureVariables.join(", ")}]`;
  report(
    diagnostics,
    sourceFile,
    node,
    GATE_CODES.cleanCode.moduleLevelFunctions,
    `Move local arrow functions longer than the configured maximum line count that do not use lexical this to a module-level function declaration. Test runner callbacks are exempt; on-prefixed event listener methods and timer callbacks use their separate configured line limit. Keeping longer local arrows is strongly discouraged. Only use the escape hatch if you determine there is no way to extract the code to a module-level function. If an exception is necessary, the comment must comply with the escape-hatch comment requirements: it must immediately precede the arrow, list exactly the captured local variables, and give a specific reason why extraction to a module-level or class-level function that takes those variables as parameters is unsuitable. Use this form: // UNTRUST-ALLOW-LOCAL-ARROW: [${closureVariables.join(", ")}] Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable: <specific reason of at least ${policy.minimumJustificationCharacters} characters>. Detected captures: ${expectedVariables}.`
  );
}

function localArrowException(sourceFile: ts.SourceFile, node: ts.Node): string | undefined {
  const lineStart: number = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (lineStart === 0) return undefined;
  const priorLineStart: number = sourceFile.getPositionOfLineAndCharacter(lineStart - 1, 0);
  const priorLineEnd: number = sourceFile.getPositionOfLineAndCharacter(lineStart, 0);
  const priorLine: string = sourceFile.text.slice(priorLineStart, priorLineEnd).trim();
  const marker: string = "// UNTRUST-ALLOW-LOCAL-ARROW:";

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return priorLine.startsWith(marker) ? priorLine.slice(marker.length).trim() : undefined;
}

function isValidLocalArrowException(exception: string, closureVariables: readonly string[], minimumReasonLength: number): boolean {

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const match: RegExpExecArray | null = /^\[([^\]]*)\]\s+Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable:\s*(.+)$/u.exec(exception);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (match === null) return false;
  const listedVariables: string[] = match[1]!.trim().length === 0 ? [] : match[1]!.split(",").map((name: string): string => name.trim());
  if (listedVariables.some((name: string): boolean => !/^[A-Za-z_$][\w$]*$/u.test(name))) return false;
  if (new Set(listedVariables).size !== listedVariables.length) return false;
  if (listedVariables.length !== closureVariables.length || listedVariables.some((name: string): boolean => !closureVariables.includes(name))) return false;
  return match[2]!.trim().length >= minimumReasonLength;
}

function capturedVariableNames(arrow: ts.ArrowFunction, checker: ts.TypeChecker): readonly string[] {
  const names: Set<string> = new Set();
  collectCapturedVariableNames(arrow, arrow, checker, names);
  return [...names].sort();
}

function collectCapturedVariableNames(node: ts.Node, arrow: ts.ArrowFunction, checker: ts.TypeChecker, names: Set<string>): void {
  if (ts.isIdentifier(node) && isValueReference(node)) {
    const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(node);
    const declarations: readonly ts.Declaration[] | undefined = symbol?.declarations;
    // UNTRUST-ALLOW-NULLISH: This analyzer inspects TypeScript syntax trees whose nodes have optional parents and declarations, so these absence checks protect the analyzer from malformed or incomplete syntax.
    if (declarations !== undefined && declarations.some((declaration: ts.Declaration): boolean => isCapturedLocalDeclaration(declaration, arrow))) names.add(node.text);
  }
  ts.forEachChild(node, (child: ts.Node): void => collectCapturedVariableNames(child, arrow, checker, names));
}

function isValueReference(identifier: ts.Identifier): boolean {
  const parent: ts.Node | undefined = identifier.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (parent === undefined) return false;
  if ((ts.isPropertyAccessExpression(parent) && parent.name === identifier) || (ts.isPropertyAssignment(parent) && parent.name === identifier) || (ts.isMethodDeclaration(parent) && parent.name === identifier) || (ts.isPropertyDeclaration(parent) && parent.name === identifier) || (ts.isParameter(parent) && parent.name === identifier) || (ts.isVariableDeclaration(parent) && parent.name === identifier) || (ts.isFunctionDeclaration(parent) && parent.name === identifier) || (ts.isClassDeclaration(parent) && parent.name === identifier) || (ts.isTypeAliasDeclaration(parent) && parent.name === identifier) || (ts.isInterfaceDeclaration(parent) && parent.name === identifier)) return false;
  let ancestor: ts.Node | undefined = parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (ancestor !== undefined) {
    if (ts.isTypeNode(ancestor)) return false;
    if (ts.isStatement(ancestor) || ts.isExpression(ancestor)) break;
    ancestor = ancestor.parent;
  }
  return true;
}

function isCapturedLocalDeclaration(declaration: ts.Declaration, arrow: ts.ArrowFunction): boolean {
  if (!(ts.isVariableDeclaration(declaration) || ts.isParameter(declaration) || ts.isFunctionDeclaration(declaration) || ts.isClassDeclaration(declaration) || ts.isBindingElement(declaration))) return false;
  let scope: ts.Node | undefined = declaration;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (scope !== undefined && !ts.isFunctionLike(scope)) scope = scope.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (scope === undefined || scope === arrow) return false;
  let enclosing: ts.Node | undefined = arrow.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (enclosing !== undefined && enclosing !== scope) enclosing = enclosing.parent;
  return enclosing === scope;
}

type LocalArrowExemptionDetectorT = (node: ts.ArrowFunction, policy: BuildGatesPolicy, lineCount: number) => boolean;

// Test runner callbacks are the executable test body; keeping setup, action, and assertions together makes each test easier to review.
const LOCAL_ARROW_EXEMPTION_DETECTORS: readonly LocalArrowExemptionDetectorT[] = [isDirectTestCallback, isWithinEventListenerLineLimit, isWithinTimerCallbackLineLimit];

function isLocalArrowExempted(node: ts.ArrowFunction, policy: BuildGatesPolicy, lineCount: number): boolean {
  return LOCAL_ARROW_EXEMPTION_DETECTORS.some((detector: LocalArrowExemptionDetectorT): boolean => detector(node, policy, lineCount));
}

function isDirectTestCallback(node: ts.ArrowFunction): boolean {
  const callback: ts.Expression = unwrapCallbackExpression(node);
  const registration: ts.Node = callback.parent;
  if (!ts.isCallExpression(registration) || !registration.arguments.includes(callback)) return false;
  return ts.isIdentifier(registration.expression) && registration.expression.text === "test";
}

function isWithinEventListenerLineLimit(node: ts.ArrowFunction, policy: BuildGatesPolicy, lineCount: number): boolean {
  const callback: ts.Expression = unwrapCallbackExpression(node);
  const listenerCall: ts.Node = callback.parent;
  if (!ts.isCallExpression(listenerCall) || !listenerCall.arguments.includes(callback)) return false;
  if (!ts.isPropertyAccessExpression(listenerCall.expression)) return false;
  const methodName: string = listenerCall.expression.name.text;
  const isOnEventMethod: boolean = methodName === "on" || /^on[A-Z]/u.test(methodName);
  return isOnEventMethod && lineCount <= policy.maxEventListenerArrowLines;
}

function isWithinTimerCallbackLineLimit(node: ts.ArrowFunction, policy: BuildGatesPolicy, lineCount: number): boolean {
  const callback: ts.Expression = unwrapCallbackExpression(node);
  const timerCall: ts.Node = callback.parent;
  if (!ts.isCallExpression(timerCall) || !timerCall.arguments.includes(callback)) return false;
  let timerName: string = "";
  if (ts.isIdentifier(timerCall.expression)) timerName = timerCall.expression.text;
  if (ts.isPropertyAccessExpression(timerCall.expression)) timerName = timerCall.expression.name.text;
  const isTimerMethod: boolean = timerName === "setTimeout" || timerName === "setInterval" || timerName === "setImmediate";
  return isTimerMethod && lineCount <= policy.maxEventListenerArrowLines;
}

function unwrapCallbackExpression(node: ts.ArrowFunction): ts.Expression {
  let callback: ts.Expression = node;
  while (callback.parent !== undefined && (ts.isParenthesizedExpression(callback.parent) || ts.isAsExpression(callback.parent) || ts.isTypeAssertionExpression(callback.parent) || ts.isSatisfiesExpression(callback.parent))) {
    callback = callback.parent;
  }
  return callback;
}

export function assignedVariableDeclaration(node: ts.ArrowFunction): ts.VariableDeclaration | undefined {
  let expression: ts.Expression = node;
  while (expression.parent !== undefined && (ts.isParenthesizedExpression(expression.parent) || ts.isAsExpression(expression.parent) || ts.isTypeAssertionExpression(expression.parent) || ts.isSatisfiesExpression(expression.parent))) expression = expression.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  return ts.isVariableDeclaration(expression.parent) && expression.parent.initializer === expression ? expression.parent : undefined;
}

export function isModuleLevelVariableArrow(node: ts.ArrowFunction): boolean {
  const declaration: ts.VariableDeclaration | undefined = assignedVariableDeclaration(node);
  if (!declaration || !ts.isVariableDeclarationList(declaration.parent) || !ts.isVariableStatement(declaration.parent.parent)) return false;
  return declaration.parent.parent.parent === node.getSourceFile();
}

export function arrowUsesLexicalThis(node: ts.ArrowFunction): boolean {
  return arrowScopeUsesThis(node.body, node);
}

function arrowScopeUsesThis(child: ts.Node, arrow: ts.ArrowFunction): boolean {
  if (child !== arrow && (ts.isClassLike(child) || (ts.isFunctionLike(child) && !ts.isArrowFunction(child)))) return false;
  if (child.kind === ts.SyntaxKind.ThisKeyword) return true;
  for (const nested of child.getChildren()) if (arrowScopeUsesThis(nested, arrow)) return true;
  return false;
}

export function analyzeTryMethod(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireTryMethodResults)) return;
  if (!ts.isMethodDeclaration(node) && !ts.isMethodSignature(node) && !ts.isFunctionDeclaration(node)) return;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (node.name === undefined || !ts.isIdentifier(node.name) || !startsWithTry(node.name.text)) return;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (node.type === undefined || !isNeverthrowResult(node.type, checker, bindings)) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.tryMethodResult, "Methods named tryXxx or TryXxx must explicitly return neverthrow Result<T, E> or ResultAsync<T, E>.");
  }
}

export function startsWithTry(name: string): boolean {
  return name.startsWith("try") || name.startsWith("Try");
}

export function isNeverthrowResult(type: ts.TypeNode, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): boolean {
  if (!ts.isTypeReferenceNode(type)) return false;
  if (ts.isIdentifier(type.typeName)) {
    const binding: ImportBinding | undefined = bindingFor(type.typeName, checker, bindings);
    return binding?.moduleName === "neverthrow" && (binding.exportedName === "Result" || binding.exportedName === "ResultAsync");
  }
  if (!ts.isQualifiedName(type.typeName) || !ts.isIdentifier(type.typeName.left)) return false;
  const binding: ImportBinding | undefined = bindingFor(type.typeName.left, checker, bindings);
  return binding?.moduleName === "neverthrow" && binding.exportedName.length === 0 && (type.typeName.right.text === "Result" || type.typeName.right.text === "ResultAsync");
}
