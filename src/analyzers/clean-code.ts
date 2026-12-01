import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { bindingFor, compareDiagnostics, hasMarkedJustification, hasModifier, propertyName, report, visit, type ImportBinding } from "./shared.js";

export const ignoredDirectoryNames = new Set([".artifacts", ".git", "coverage", "dist", "dist-types", "node_modules", "test-dist"]);

export function analyzeTestDirectories(rootDirectory: string, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  if (!policy.requireTestDirectoriesAdjacentToSource) return [];
  const diagnostics: GateDiagnostic[] = [];
  const pending: string[] = [rootDirectory];
  while (pending.length > 0) {
    const directory = pending.pop();
    if (directory === undefined) continue;
    let entries: readonly fs.Dirent[];
    try { entries = fs.readdirSync(directory, { withFileTypes: true }); }
    catch { continue; }
    for (const entry of entries) {
      if (!entry.isDirectory() || ignoredDirectoryNames.has(entry.name)) continue;
      const child = path.join(directory, entry.name);
      if ((entry.name === "test" || entry.name === "tests") && !fs.existsSync(path.join(directory, "src"))) {
        diagnostics.push({ code: GATE_CODES.cleanCode.testDirectoryLayout, fileName: child, line: 1, column: 1, message: "A test or tests directory must be a sibling of src. Move it beneath the owning component, for example server/tests beside server/src." });
      }
      pending.push(child);
    }
  }
  return diagnostics.sort(compareDiagnostics);
}

export function analyzeTypeScriptSource(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (policy.requireTypeScriptSources && /\.(?:js|mjs)$/i.test(sourceFile.fileName)) report(diagnostics, sourceFile, sourceFile, GATE_CODES.cleanCode.typescriptSources, "JavaScript source files are forbidden; convert this file to TypeScript (.ts or .tsx).");
}

export function analyzeTypeAliasSuffix(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTypeAliasSuffixT) return;
  visit(sourceFile, node => {
    if (ts.isTypeAliasDeclaration(node) && !node.name.text.endsWith("T")) report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.typeAliasSuffix, "Type aliases must end with T; rename this alias to make its type-only role explicit.");
    else if ((ts.isInterfaceDeclaration(node) || ts.isClassDeclaration(node) || ts.isEnumDeclaration(node)) && node.name !== undefined && node.name.text.endsWith("T")) report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.typeAliasSuffix, "The T suffix is reserved for type aliases; rename this interface, class, or enum without T.");
  });
}

export function analyzeObjectTypeAliases(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.preferInterfacesForObjectTypes) return;
  visit(sourceFile, (node: ts.Node): void => {
    if (!ts.isTypeAliasDeclaration(node) || !ts.isTypeLiteralNode(node.type)) return;
    if (!node.type.members.some((member: ts.TypeElement): boolean => ts.isPropertySignature(member))) return;
    if (!node.type.members.every((member: ts.TypeElement): boolean => ts.isPropertySignature(member) || ts.isMethodSignature(member))) return;
    report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.objectTypeAlias, "Use an interface for a named object type with fields. Keep type aliases for unions, intersections, tuples, primitives, function types, and computed types.");
  });
}

export interface TestOnlyTypeReference {
  readonly node: ts.Node;
  readonly usedOutsideTests: boolean;
  readonly definedInsideTests: boolean;
}

export function collectTestOnlyTypeReferences(program: ts.Program, checker: ts.TypeChecker, policy: BuildGatesPolicy): readonly TestOnlyTypeReference[] {
  if (!policy.requireTestOnlyTypesInsideTests) return [];
  const references = new Map<ts.Symbol, { nodes: ts.Node[]; usedOutsideTests: boolean; definedInsideTests: boolean }>();
  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile || isIgnoredSourceFile(sourceFile)) continue;
    const withinTests = isTestDirectorySourceFile(sourceFile);
    visit(sourceFile, node => {
      if (!ts.isTypeReferenceNode(node) && !ts.isExpressionWithTypeArguments(node)) return;
      const name = ts.isTypeReferenceNode(node) ? node.typeName : node.expression;
      const symbol = canonicalSymbol(checker.getSymbolAtLocation(name), checker);
      if (symbol === undefined || !isProductionTypeSymbol(symbol)) return;
      const existing = references.get(symbol) ?? { nodes: [], usedOutsideTests: false, definedInsideTests: isTestDirectorySourceFile(symbol.valueDeclaration?.getSourceFile() ?? symbol.declarations?.[0]?.getSourceFile()) };
      if (withinTests) existing.nodes.push(node);
      else existing.usedOutsideTests = true;
      references.set(symbol, existing);
    });
  }
  return [...references.values()].flatMap(reference => reference.usedOutsideTests || reference.definedInsideTests ? [] : reference.nodes.map(node => ({ node, usedOutsideTests: reference.usedOutsideTests, definedInsideTests: reference.definedInsideTests })));
}

export function analyzeTestOnlyTypeReferences(sourceFile: ts.SourceFile, references: readonly TestOnlyTypeReference[], policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTestOnlyTypesInsideTests) return;
  for (const reference of references) {
    if (reference.node.getSourceFile() === sourceFile) report(diagnostics, sourceFile, reference.node, GATE_CODES.cleanCode.testOnlyTypes, "This interface or type alias is referenced only by tests; define it under the sibling test or tests directory instead of production source.");
  }
}

export function canonicalSymbol(symbol: ts.Symbol | undefined, checker: ts.TypeChecker): ts.Symbol | undefined {
  return symbol !== undefined && (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
}

export function isProductionTypeSymbol(symbol: ts.Symbol): boolean {
  return symbol.declarations?.some(declaration => {
    const sourceFile = declaration.getSourceFile();
    return !sourceFile.isDeclarationFile && !isIgnoredSourceFile(sourceFile)
      && (ts.isInterfaceDeclaration(declaration) || ts.isTypeAliasDeclaration(declaration));
  }) === true;
}

export function isIgnoredSourceFile(sourceFile: ts.SourceFile): boolean {
  return sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\");
}

export function isTestDirectorySourceFile(sourceFile: ts.SourceFile | undefined): boolean {
  if (sourceFile === undefined) return false;
  let directory = path.dirname(sourceFile.fileName);
  while (directory !== path.dirname(directory)) {
    const name = path.basename(directory).toLowerCase();
    if ((name === "test" || name === "tests") && ts.sys.directoryExists(path.join(path.dirname(directory), "src"))) return true;
    directory = path.dirname(directory);
  }
  return false;
}

export function analyzeTestFileLocation(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTestsUnderTestDirectory || !/\.(?:test|spec|case)\.[cm]?[jt]sx?$/i.test(sourceFile.fileName)) return;
  let directory = path.dirname(sourceFile.fileName);
  while (directory !== path.dirname(directory)) {
    const name = path.basename(directory).toLowerCase();
    if ((name === "test" || name === "tests") && ts.sys.directoryExists(path.join(path.dirname(directory), "src"))) return;
    directory = path.dirname(directory);
  }
  report(diagnostics, sourceFile, sourceFile, GATE_CODES.cleanCode.testFileLocation, "Place test files beneath a test or tests directory that is a sibling of src; prefer the plural tests directory.");
}

export function analyzeTestCaseModule(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTestCaseModules || !/\.(?:test|spec|case)\.[cm]?[jt]sx?$/i.test(sourceFile.fileName)) return;
  const testCalls: ts.CallExpression[] = [];
  visit(sourceFile, node => {
    if (ts.isCallExpression(node) && isTestCaseCall(node)) testCalls.push(node);
  });
  const isCaseModule = /\.case\.[cm]?[jt]sx?$/i.test(sourceFile.fileName);
  if (!isCaseModule) {
    for (const call of testCalls) report(diagnostics, sourceFile, call, GATE_CODES.cleanCode.testCaseModules, "Register test cases from one-test *.case.* modules; lifecycle *.test.* suites must not declare test cases directly.");
    return;
  }
  if (testCalls.length !== 1) {
    report(diagnostics, sourceFile, sourceFile, GATE_CODES.cleanCode.testCaseModules, "A test case module must register exactly one test case.");
    return;
  }
  const metadata = findTestCaseMetadata(sourceFile);
  if (metadata === undefined) {
    report(diagnostics, sourceFile, testCalls[0], GATE_CODES.cleanCode.testCaseModules, "Export TEST_CASE_METADATA with a title and prompt provenance for this test case.");
    return;
  }
  if (!hasValidTestCaseMetadata(metadata)) {
    report(diagnostics, sourceFile, metadata, GATE_CODES.cleanCode.testCaseModules, "TEST_CASE_METADATA must contain a non-empty title and a prompt history array; history entries require when and text.");
  }
  if (!isMetadataTitle(testCalls[0].arguments[0])) report(diagnostics, sourceFile, testCalls[0], GATE_CODES.cleanCode.testCaseModules, "Pass TEST_CASE_METADATA.title as the test title so prompt provenance is attached to the registered test.");
  if (!isWithinExportedFunction(testCalls[0])) report(diagnostics, sourceFile, testCalls[0], GATE_CODES.cleanCode.testCaseModules, "Register the test from an exported function so a lifecycle suite can import it after shared setup is declared.");
}

export function isTestCaseCall(node: ts.CallExpression): boolean {
  return ts.isIdentifier(node.expression) && (node.expression.text === "test" || node.expression.text === "it");
}

export function findTestCaseMetadata(sourceFile: ts.SourceFile): ts.ObjectLiteralExpression | undefined {
  for (const statement of sourceFile.statements) {
    if (!ts.isVariableStatement(statement) || !statement.modifiers?.some(item => item.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || declaration.name.text !== "TEST_CASE_METADATA" || declaration.initializer === undefined) continue;
      return ts.isObjectLiteralExpression(declaration.initializer) ? declaration.initializer : undefined;
    }
  }
  return undefined;
}

export function hasValidTestCaseMetadata(metadata: ts.ObjectLiteralExpression): boolean {
  const title = propertyValue(metadata, "title");
  const prompt = propertyValue(metadata, "prompt");
  if (!isNonEmptyString(title) || prompt === undefined || !ts.isObjectLiteralExpression(prompt)) return false;
  const availability = propertyValue(prompt, "availability");
  if (availability === undefined || !ts.isStringLiteral(availability)) return false;
  const history = propertyValue(prompt, "history");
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
  const history = node.parent.parent;
  if (!ts.isPropertyAssignment(history) || !ts.isIdentifier(history.name) || history.name.text !== "history") return false;
  if (!ts.isObjectLiteralExpression(history.parent)) return false;
  const prompt = history.parent.parent;
  if (!ts.isPropertyAssignment(prompt) || !ts.isIdentifier(prompt.name) || prompt.name.text !== "prompt") return false;
  if (!ts.isObjectLiteralExpression(prompt.parent)) return false;
  const metadata = prompt.parent.parent;
  return ts.isVariableDeclaration(metadata) && ts.isIdentifier(metadata.name) && metadata.name.text === "TEST_CASE_METADATA";
}

export function propertyValue(object: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const property of object.properties) {
    if (!ts.isPropertyAssignment(property) || !ts.isIdentifier(property.name) || property.name.text !== name) continue;
    return property.initializer;
  }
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
  while (current !== undefined) {
    if ((ts.isFunctionDeclaration(current) || ts.isVariableDeclaration(current)) && hasExportModifier(current)) return true;
    current = current.parent;
  }
  return false;
}

export function hasExportModifier(node: ts.Node): boolean {
  if (ts.isFunctionDeclaration(node)) return node.modifiers?.some(item => item.kind === ts.SyntaxKind.ExportKeyword) === true;
  if (!ts.isVariableDeclaration(node)) return false;
  const statement = node.parent.parent;
  return ts.isVariableStatement(statement) && statement.modifiers?.some(item => item.kind === ts.SyntaxKind.ExportKeyword) === true;
}

export function defineTypesArguments(node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): readonly ts.TypeNode[] {
  let name: ts.Node | undefined;
  let args: ts.NodeArray<ts.TypeNode> | undefined;
  if (ts.isTypeQueryNode(node)) { name = node.exprName; args = node.typeArguments; }
  else if (ts.isCallExpression(node)) { name = node.expression; args = node.typeArguments; }
  if (name === undefined || args === undefined) return [];
  return isDefineTypesReference(name, checker, bindings) ? args : [];
}

export function isDefineTypesReference(name: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): boolean {
  const identifier = ts.isIdentifier(name) ? name : ts.isQualifiedName(name) ? name.right : ts.isPropertyAccessExpression(name) ? name.name : undefined;
  if (identifier === undefined) return false;
  const binding = ts.isIdentifier(name) ? bindingFor(name, checker, bindings) : undefined;
  return identifier.text === "defineTypes" || (binding?.moduleName === "@untrust/vv" && binding.exportedName === "defineTypes");
}

export function analyzeDefineTypesField(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireDefineTypesFieldAlias) return;
  if (ts.isCallExpression(node) && isDefineTypesReference(node.expression, checker, bindings)) {
    const definitions = resolveDefinitionsObject(node.arguments[0], checker);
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
      if (!ts.isPropertySignature(member) || member.type === undefined) continue;
      if (containsInlineObjectType(member.type)) report(diagnostics, sourceFile, member.type, GATE_CODES.cleanCode.defineTypesFieldAlias, "Define a named type alias for this defineTypes field instead of an inline object type.");
    }
  }
}

export function resolveDefinitionsObject(expression: ts.Expression | undefined, checker: ts.TypeChecker): ts.ObjectLiteralExpression | undefined {
  const seen = new Set<ts.Symbol>();
  let current = expression;
  while (current !== undefined) {
    if (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isSatisfiesExpression(current) || ts.isTypeAssertionExpression(current)) { current = current.expression; continue; }
    if (ts.isObjectLiteralExpression(current)) return current;
    if (!ts.isIdentifier(current)) return undefined;
    const symbol = checker.getSymbolAtLocation(current);
    if (symbol === undefined || seen.has(symbol)) return undefined;
    seen.add(symbol);
    const declaration = symbol.valueDeclaration;
    if (declaration === undefined || !ts.isVariableDeclaration(declaration) || declaration.getSourceFile() !== current.getSourceFile()) return undefined;
    current = declaration.initializer;
  }
  return undefined;
}

export function containsInlineObjectType(node: ts.Node): boolean {
  if (ts.isTypeLiteralNode(node) || ts.isMappedTypeNode(node)) return true;
  return ts.forEachChild(node, containsInlineObjectType) === true;
}

export function analyzeBareFlag(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.disallowBareFlagName || !(ts.isIdentifier(node) || ts.isPrivateIdentifier(node) || (ts.isStringLiteral(node) && ts.isPropertyName(node) && 'name' in node.parent && node.parent.name === node))) return;
  if (node.text.replace(/^#/, "").toLowerCase() !== "flag") return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.descriptiveNames, "The name 'flag' is non-descriptive; use a name that explains what the value represents and what each state means.");
}

export function analyzeBooleanField(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.disallowBooleanFields || (!ts.isPropertyDeclaration(node) && !ts.isPropertySignature(node) && !(ts.isParameter(node) && ts.isParameterPropertyDeclaration(node, node.parent)))) return;
  const type = checker.getTypeAtLocation(node);
  const alternatives = type.isUnion() ? type.types.filter(item => (item.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)) === 0) : [type];
  const isBoolean = alternatives.length > 0 && alternatives.every(item => (item.flags & ts.TypeFlags.BooleanLike) !== 0) && (alternatives.length > 1 || (alternatives[0].flags & ts.TypeFlags.Boolean) !== 0);
  if (!isBoolean || hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-BOOLEAN:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.booleanFields, "Boolean field obscures its states; prefer a domain enum. For a legacy boundary, add a reviewed UNTRUST-ALLOW-BOOLEAN justification.");
}

export function analyzeDefineTypesReturnType(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireDefineTypesReturnTypeAlias || !ts.isTypeReferenceNode(node) || !ts.isIdentifier(node.typeName) || node.typeName.text !== "ReturnType") return;
  let parent: ts.Node | undefined = node.parent;
  while (parent !== undefined) {
    let name: ts.Node | undefined;
    let args: ts.NodeArray<ts.TypeNode> | undefined;
    if (ts.isTypeQueryNode(parent)) { name = parent.exprName; args = parent.typeArguments; }
    else if (ts.isCallExpression(parent)) { name = parent.expression; args = parent.typeArguments; }
    if (name !== undefined && args !== undefined && args.some(arg => arg.pos <= node.pos && node.end <= arg.end)) {
      const identifier = ts.isIdentifier(name) ? name : ts.isQualifiedName(name) ? name.right : ts.isPropertyAccessExpression(name) ? name.name : undefined;
      if (identifier !== undefined && (identifier.text === "defineTypes" || (ts.isIdentifier(name) && bindingFor(name, checker, bindings)?.moduleName === "@untrust/vv" && bindingFor(name, checker, bindings)?.exportedName === "defineTypes"))) {
        report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.defineTypesReturnTypeAlias, "Define a type alias for ReturnType outside defineTypes type arguments and use the alias here.");
        return;
      }
    }
    parent = parent.parent;
  }
}

export function analyzeQualifiedTypeof(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireQualifiedTypeofAlias || !ts.isTypeQueryNode(node) || !ts.isQualifiedName(node.exprName)) return;
  let parent: ts.Node = node.parent;
  while (ts.isParenthesizedTypeNode(parent)) parent = parent.parent;
  if (ts.isTypeAliasDeclaration(parent)) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.qualifiedTypeofAlias, "Define a type alias for the qualified typeof query and use that alias here.");
}

export function analyzeMemberLines(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.interfaceFieldPerLine) return;
  if (!ts.isInterfaceDeclaration(node) && !ts.isTypeLiteralNode(node) && !ts.isObjectLiteralExpression(node)) return;
  if (isPromptHistoryEntry(node)) {
    const start = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
    const end = sourceFile.getLineAndCharacterOfPosition(node.getEnd() - 1).line;
    if (start !== end) report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.memberFormatting, "Keep each prompt history entry on one line.");
    return;
  }
  const members: readonly ts.Node[] = ts.isInterfaceDeclaration(node) || ts.isTypeLiteralNode(node) ? node.members : ts.isObjectLiteralExpression(node) ? node.properties : [];
  const isObject = ts.isTypeLiteralNode(node) || ts.isObjectLiteralExpression(node);
  const isUnionBranch = ts.isTypeLiteralNode(node) && ts.isUnionTypeNode(node.parent);
  if (isObject) {
    const text = node.getText(sourceFile);
    const multiline = /[\r\n]/.test(text);
    // Do not flatten comments or literal content: their line breaks can be semantically significant.
    const safeToCompact = !/\/\/|\/\*|`|\\\r?\n/.test(text);
    const compact = multiline && safeToCompact ? text.replace(/[ \t]*\r?\n[ \t]*/g, " ") : text;
    if (compact.length <= 60 && (!multiline || safeToCompact)) {
      if (multiline) report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.memberFormatting, "This object is 60 characters or shorter; keep it on one line. For longer objects, put each member on its own line.");
      return;
    }
  }
  const opening = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  const openingLineStart = sourceFile.getPositionOfLineAndCharacter(opening.line, 0);
  const openingPrefix = sourceFile.text.slice(openingLineStart, node.getStart(sourceFile));
  const openingIndent = openingPrefix.match(/^[ \t]*/)?.[0] ?? "";
  const standaloneUnionBranch = isUnionBranch && /^\s*\|\s*$/.test(openingPrefix);
  const requiredIndent = openingIndent + (standaloneUnionBranch ? "    " : "  ");
  let previousEndLine = -1;
  for (const member of members) {
    const start = member.getStart(sourceFile);
    const startLine = sourceFile.getLineAndCharacterOfPosition(start).line;
    const lineStart = sourceFile.getPositionOfLineAndCharacter(startLine, 0);
    const prefix = sourceFile.text.slice(lineStart, start);
    if (startLine <= previousEndLine) report(diagnostics, sourceFile, member, GATE_CODES.cleanCode.memberFormatting, "Interface and object members must each occupy a separate line.");
    else if (isObject && startLine === opening.line) report(diagnostics, sourceFile, member, GATE_CODES.cleanCode.memberFormatting, "The first object member must start on a new line after the opening brace.");
    else if (isObject && (standaloneUnionBranch ? prefix.length <= openingIndent.length || !/^[ \t]*$/.test(prefix) : prefix !== requiredIndent)) {
      const message = standaloneUnionBranch
        ? "Union variant fields must be indented beyond the union branch line."
        : "Object members must be indented two spaces beyond the opening brace's line indentation.";
      report(diagnostics, sourceFile, member, GATE_CODES.cleanCode.memberFormatting, message);
    }
    previousEndLine = sourceFile.getLineAndCharacterOfPosition(member.getEnd() - 1).line;
  }
}

export function analyzeVariableDeclaration(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isVariableDeclaration(node)) return;
  const declarations = node.parent;
  if (!ts.isVariableDeclarationList(declarations)) return;
  if (policy.requireExplicitLocalTypes && (declarations.flags & ts.NodeFlags.BlockScoped) === 0) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.explicitLocalTypes, "'var' is forbidden. Use a typed const, or a typed let only when reassignment is necessary.");
    return;
  }
  const isIterationBinding = ts.isForOfStatement(declarations.parent) || ts.isForInStatement(declarations.parent);
  if (policy.requireExplicitLocalTypes && node.type === undefined && !isVariableBoundArrow(node.initializer) && !isIterationBinding) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.cleanCode.explicitLocalTypes, "Local const and let declarations require an explicit type annotation.");
    return;
  }
  if (node.type !== undefined && policy.disallowStringLiteralVariableTypes && isStringLiteralType(node.type)) report(diagnostics, sourceFile, node.type, GATE_CODES.cleanCode.stringLiteralVariableType, "A variable type must not be a string literal. Use string, or a named type alias when the value belongs to a closed vocabulary.");
  if (node.type !== undefined && policy.disallowInlineLiteralUnionVariableTypes && isLiteralUnionType(node.type)) report(diagnostics, sourceFile, node.type, GATE_CODES.cleanCode.inlineLiteralUnionVariableType, "Do not enumerate literal values in a variable type annotation. Define a named type alias or enum, then annotate the variable with that name.");
}

export function analyzeChainedTernary(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.disallowChainedTernaries || !ts.isConditionalExpression(node)) return;
  if (!containsNestedConditional(node.condition) && !containsNestedConditional(node.whenTrue) && !containsNestedConditional(node.whenFalse)) return;
  report(diagnostics, sourceFile, node, GATE_CODES.cleanCode.chainedTernary, "Chained ternary operators are forbidden. Split the decision into named intermediate variables or if/else branches.");
}

function containsNestedConditional(node: ts.Node): boolean {
  let nested: boolean = false;
  const inspect = (candidate: ts.Node): void => {
    if (nested) return;
    if (ts.isConditionalExpression(candidate)) {
      nested = true;
      return;
    }
    if (ts.isFunctionLike(candidate)) return;
    ts.forEachChild(candidate, inspect);
  };
  inspect(node);
  return nested;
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
  if (!policy.requireTopLevelImports) return;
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
  if (!policy.requireExplicitLocalTypes || !ts.isArrowFunction(node)) return;
  if (isVariableBoundArrow(node)) {
    const variable: ts.VariableDeclaration = node.parent as ts.VariableDeclaration;
    if (node.type !== undefined) {
      if (policy.disallowDuplicateArrowTypeAnnotations && variable.type !== undefined && node.parameters.every((parameter: ts.ParameterDeclaration): boolean => parameter.type !== undefined)) {
        report(diagnostics, sourceFile, variable.type, GATE_CODES.cleanCode.duplicateArrowType, "The fully typed arrow function already defines this variable's type; remove the duplicate variable type annotation.");
      }
      return;
    }
    report(diagnostics, sourceFile, node.equalsGreaterThanToken, GATE_CODES.cleanCode.explicitLocalTypes, "Arrow functions assigned to variables require an explicit return type annotation.");
    return;
  }
  if (node.type !== undefined) return;
  const inferredSignature: ts.Signature | undefined = checker.getSignatureFromDeclaration(node);
  if (inferredSignature !== undefined && isVoidLikeType(checker.getReturnTypeOfSignature(inferredSignature))) return;
  const expectedReturnType: ts.Type | undefined = contextualCallbackReturnType(node, checker);
  if (expectedReturnType === undefined || isVoidLikeType(expectedReturnType)) return;
  report(diagnostics, sourceFile, node.equalsGreaterThanToken, GATE_CODES.cleanCode.explicitLocalTypes, "Arrow function callbacks with a non-void return type require an explicit return type annotation.");
}

function contextualCallbackReturnType(node: ts.ArrowFunction, checker: ts.TypeChecker): ts.Type | undefined {
  let callback: ts.Expression = node;
  while (callback.parent !== undefined && (ts.isParenthesizedExpression(callback.parent) || ts.isAsExpression(callback.parent) || ts.isTypeAssertionExpression(callback.parent) || ts.isSatisfiesExpression(callback.parent))) callback = callback.parent;
  const call: ts.Node = callback.parent;
  if (!ts.isCallExpression(call) || !call.arguments.includes(callback) || isTestRunnerCallback(call, callback)) return undefined;
  const contextualType: ts.Type | undefined = checker.getContextualType(node);
  if (contextualType === undefined) return undefined;
  const signatures: readonly ts.Signature[] = checker.getSignaturesOfType(contextualType, ts.SignatureKind.Call);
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
  if (!policy.requireModuleLevelFunctions || !ts.isArrowFunction(node)) return;
  const startLine: number = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
  const endLine: number = sourceFile.getLineAndCharacterOfPosition(node.getEnd()).line;
  const lineCount: number = endLine - startLine + 1;
  if (isModuleLevelVariableArrow(node) || arrowUsesLexicalThis(node)) return;
  if (isLocalArrowExempted(node, policy, lineCount) || lineCount <= policy.maxLocalArrowLines) return;
  const declaration: ts.VariableDeclaration | undefined = assignedVariableDeclaration(node);
  const justificationNode: ts.Node = declaration ?? node;
  const closureVariables: readonly string[] = capturedVariableNames(node, checker);
  const exception: string | undefined = localArrowException(sourceFile, justificationNode);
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
  if (lineStart === 0) return undefined;
  const priorLineStart: number = sourceFile.getPositionOfLineAndCharacter(lineStart - 1, 0);
  const priorLineEnd: number = sourceFile.getPositionOfLineAndCharacter(lineStart, 0);
  const priorLine: string = sourceFile.text.slice(priorLineStart, priorLineEnd).trim();
  const marker: string = "// UNTRUST-ALLOW-LOCAL-ARROW:";
  return priorLine.startsWith(marker) ? priorLine.slice(marker.length).trim() : undefined;
}

function isValidLocalArrowException(exception: string, closureVariables: readonly string[], minimumReasonLength: number): boolean {
  const match: RegExpExecArray | null = /^\[([^\]]*)\]\s+Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable:\s*(.+)$/u.exec(exception);
  if (match === null) return false;
  const listedVariables: string[] = match[1]!.trim().length === 0 ? [] : match[1]!.split(",").map((name: string): string => name.trim());
  if (listedVariables.some((name: string): boolean => !/^[A-Za-z_$][\w$]*$/u.test(name))) return false;
  if (new Set(listedVariables).size !== listedVariables.length) return false;
  if (listedVariables.length !== closureVariables.length || listedVariables.some((name: string): boolean => !closureVariables.includes(name))) return false;
  return match[2]!.trim().length >= minimumReasonLength;
}

function capturedVariableNames(arrow: ts.ArrowFunction, checker: ts.TypeChecker): readonly string[] {
  const names: Set<string> = new Set();
  const inspect = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && isValueReference(node)) {
      const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(node);
      const declarations: readonly ts.Declaration[] | undefined = symbol?.declarations;
      if (declarations !== undefined && declarations.some((declaration: ts.Declaration): boolean => isCapturedLocalDeclaration(declaration, arrow))) names.add(node.text);
    }
    ts.forEachChild(node, inspect);
  };
  inspect(arrow);
  return [...names].sort();
}

function isValueReference(identifier: ts.Identifier): boolean {
  const parent: ts.Node | undefined = identifier.parent;
  if (parent === undefined) return false;
  if ((ts.isPropertyAccessExpression(parent) && parent.name === identifier) || (ts.isPropertyAssignment(parent) && parent.name === identifier) || (ts.isMethodDeclaration(parent) && parent.name === identifier) || (ts.isPropertyDeclaration(parent) && parent.name === identifier) || (ts.isParameter(parent) && parent.name === identifier) || (ts.isVariableDeclaration(parent) && parent.name === identifier) || (ts.isFunctionDeclaration(parent) && parent.name === identifier) || (ts.isClassDeclaration(parent) && parent.name === identifier) || (ts.isTypeAliasDeclaration(parent) && parent.name === identifier) || (ts.isInterfaceDeclaration(parent) && parent.name === identifier)) return false;
  let ancestor: ts.Node | undefined = parent;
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
  while (scope !== undefined && !ts.isFunctionLike(scope)) scope = scope.parent;
  if (scope === undefined || scope === arrow) return false;
  let enclosing: ts.Node | undefined = arrow.parent;
  while (enclosing !== undefined && enclosing !== scope) enclosing = enclosing.parent;
  return enclosing === scope;
}

type LocalArrowExemptionDetectorT = (node: ts.ArrowFunction, policy: BuildGatesPolicy, lineCount: number) => boolean;

// Test runner callbacks are the executable test body; keeping setup, action, and assertions together makes each test easier to review.
const LOCAL_ARROW_EXEMPTION_DETECTORS: readonly LocalArrowExemptionDetectorT[] = [isDirectTestCallback, isWithinEventListenerLineLimit, isWithinTimerCallbackLineLimit];

function isLocalArrowExempted(node: ts.ArrowFunction, policy: BuildGatesPolicy, lineCount: number): boolean {
  return LOCAL_ARROW_EXEMPTION_DETECTORS.some((detector: LocalArrowExemptionDetectorT) => detector(node, policy, lineCount));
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
  return ts.isVariableDeclaration(expression.parent) && expression.parent.initializer === expression ? expression.parent : undefined;
}

export function isModuleLevelVariableArrow(node: ts.ArrowFunction): boolean {
  const declaration: ts.VariableDeclaration | undefined = assignedVariableDeclaration(node);
  if (!declaration || !ts.isVariableDeclarationList(declaration.parent) || !ts.isVariableStatement(declaration.parent.parent)) return false;
  return declaration.parent.parent.parent === node.getSourceFile();
}

export function arrowUsesLexicalThis(node: ts.ArrowFunction): boolean {
  let usesThis: boolean = false;
  const visitArrowScope: (child: ts.Node) => void = (child: ts.Node): void => {
    if (child !== node && (ts.isClassLike(child) || (ts.isFunctionLike(child) && !ts.isArrowFunction(child)))) return;
    if (child.kind === ts.SyntaxKind.ThisKeyword) usesThis = true;
    child.forEachChild(visitArrowScope);
  };
  visitArrowScope(node.body);
  return usesThis;
}

export function analyzeTryMethod(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTryMethodResults) return;
  if (!ts.isMethodDeclaration(node) && !ts.isMethodSignature(node) && !ts.isFunctionDeclaration(node)) return;
  if (node.name === undefined || !ts.isIdentifier(node.name) || !startsWithTry(node.name.text)) return;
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
    const binding = bindingFor(type.typeName, checker, bindings);
    return binding?.moduleName === "neverthrow" && (binding.exportedName === "Result" || binding.exportedName === "ResultAsync");
  }
  if (!ts.isQualifiedName(type.typeName) || !ts.isIdentifier(type.typeName.left)) return false;
  const binding = bindingFor(type.typeName.left, checker, bindings);
  return binding?.moduleName === "neverthrow" && binding.exportedName.length === 0 && (type.typeName.right.text === "Result" || type.typeName.right.text === "ResultAsync");
}
