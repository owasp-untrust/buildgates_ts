import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import type { BuildGatesPolicy, ForbiddenImportRule } from "./policy.js";

export type GateCodeT = "UBG001" | "UBG002" | "UBG003" | "UBG004" | "UBG005" | "UBG006" | "UBG008" | "UBG014" | "UBG016" | "UBG017" | "UBG018" | "UBG019" | "UBG020" | "UBG021" | "UBG022" | "UBG023" | "UBG024" | "UBG025" | "UBG026" | "UBG027" | "UBG028" | "UBG029" | "UBG030" | "UBG031" | "UBG032" | "UBG033" | "UBG034" | "UBG035" | "UBG036";
export interface GateDiagnostic {
  readonly code: GateCodeT;
  readonly fileName: string;
  readonly line: number;
  readonly column: number;
  readonly message: string;
}
interface ImportBinding {
  readonly moduleName: string;
  readonly exportedName: string;
  readonly forbidden: boolean;
}

export function analyzeProgram(program: ts.Program, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  const checker = program.getTypeChecker();
  const diagnostics: GateDiagnostic[] = [];
  const testOnlyTypeReferences = collectTestOnlyTypeReferences(program, checker, policy);
  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile || sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\")) continue;
    const bindings = collectImportBindings(sourceFile, checker, policy, diagnostics);
    analyzeTypeScriptSource(sourceFile, policy, diagnostics);
    analyzeTestFileLocation(sourceFile, policy, diagnostics);
    analyzeTestOnlyTypeReferences(sourceFile, testOnlyTypeReferences, diagnostics);
    analyzeTypeAliasSuffix(sourceFile, policy, diagnostics);
    analyzeTestCaseModule(sourceFile, policy, diagnostics);
    visit(sourceFile, node => {
      analyzeNullish(sourceFile, node, policy, diagnostics);
      analyzeMemberState(sourceFile, node, policy, diagnostics);
      analyzeMemberLines(sourceFile, node, policy, diagnostics);
      analyzeQualifiedTypeof(sourceFile, node, policy, diagnostics);
      analyzeDefineTypesReturnType(sourceFile, node, checker, bindings, policy, diagnostics);
      analyzeDefineTypesField(sourceFile, node, checker, bindings, policy, diagnostics);
      analyzeBareFlag(sourceFile, node, policy, diagnostics);
      analyzeBooleanField(sourceFile, node, checker, policy, diagnostics);
      analyzeVariableDeclaration(sourceFile, node, policy, diagnostics);
      analyzeInlineImport(sourceFile, node, policy, diagnostics);
      analyzeArrowFunction(sourceFile, node, diagnostics);
      analyzeLocalArrowFunction(sourceFile, node, policy, diagnostics);
      analyzeLogging(sourceFile, node, policy, diagnostics);
      analyzeFetch(sourceFile, node, checker, policy, diagnostics);
      analyzeTryMethod(sourceFile, node, checker, bindings, diagnostics);
      analyzeDynamicObjectAccess(sourceFile, node, checker, diagnostics);
      analyzeObjectComposition(sourceFile, node, diagnostics);
      analyzeCall(sourceFile, node, checker, bindings, policy, diagnostics);
      analyzeRecordType(sourceFile, node, policy, diagnostics);
    });
  }
  return diagnostics.sort(compareDiagnostics);
}

function analyzeRecordType(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireMapInsteadOfRecord || !ts.isTypeReferenceNode(node) || !ts.isIdentifier(node.typeName) || node.typeName.text !== "Record" || hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-RECORD:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, node.typeName, "UBG032", "Record types are forbidden because they encourage dynamic ordinary-object keys and prototype-pollution risks. Use Map<key, value> instead.");
}

function analyzeFetch(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  let target: ts.Node | undefined;
  if (ts.isIdentifier(node) && node.text === "fetch" && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) {
    const symbol = checker.getSymbolAtLocation(node);
    const binding = ts.isBindingElement(node.parent) ? node.parent : undefined;
    const destructuring = binding !== undefined && ts.isObjectBindingPattern(binding.parent) && ts.isVariableDeclaration(binding.parent.parent) ? binding.parent.parent : undefined;
    const globalBinding = destructuring?.initializer !== undefined && ts.isIdentifier(destructuring.initializer) && ["globalThis", "window", "self"].includes(destructuring.initializer.text);
    if (globalBinding || symbol?.declarations?.some(declaration => declaration.getSourceFile().isDeclarationFile) === true) target = node;
  } else if (ts.isPropertyAccessExpression(node) && node.name.text === "fetch" && ts.isIdentifier(node.expression) && ["globalThis", "window", "self"].includes(node.expression.text)) target = node;
  else if (ts.isElementAccessExpression(node) && ts.isIdentifier(node.expression) && ["globalThis", "window", "self"].includes(node.expression.text) && ts.isStringLiteral(node.argumentExpression) && node.argumentExpression.text === "fetch") target = node;
  if (target === undefined) return;
  let enclosing: ts.Node | undefined = target.parent;
  while (enclosing !== undefined && !ts.isFunctionLike(enclosing)) enclosing = enclosing.parent;
  const inWrapper = enclosing !== undefined && ((ts.isFunctionDeclaration(enclosing) && enclosing.name?.text === "loggedFetch") || ((ts.isArrowFunction(enclosing) || ts.isFunctionExpression(enclosing)) && ts.isVariableDeclaration(enclosing.parent) && ts.isIdentifier(enclosing.parent.name) && enclosing.parent.name.text === "loggedFetch"));
  if (inWrapper && hasMarkedJustification(sourceFile, target, "UNTRUST-ALLOW-DIRECT-FETCH:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, target, "UBG031", "Use loggedFetch for HTTP requests so requests and their outcomes are logged.");
}

function analyzeLogging(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (ts.isThrowStatement(node) && !hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-UNLOGGED-THROW:", policy.minimumJustificationCharacters)) {
    report(diagnostics, sourceFile, node, "UBG030", "Use logAndThrow(error), or explain in a preceding UNTRUST-ALLOW-UNLOGGED-THROW comment why it is not logged here or where it was logged.");
  }
  const promiseCatch = ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "catch" ? node.arguments[0] : undefined;
  const callback = promiseCatch !== undefined && (ts.isArrowFunction(promiseCatch) || ts.isFunctionExpression(promiseCatch)) ? promiseCatch : undefined;
  if (!ts.isCatchClause(node) && promiseCatch === undefined) return;
  if (!ts.isCatchClause(node) && callback === undefined) {
    report(diagnostics, sourceFile, node, "UBG029", "Use an inline catch callback that starts by logging the caught error.");
    return;
  }
  const variable = ts.isCatchClause(node) ? node.variableDeclaration?.name : callback?.parameters[0]?.name;
  const first = ts.isCatchClause(node) ? node.block.statements[0] : callback !== undefined && ts.isBlock(callback.body) ? callback.body.statements[0] : undefined;
  if (variable === undefined || !ts.isIdentifier(variable) || first === undefined || !ts.isExpressionStatement(first) || !ts.isCallExpression(first.expression)) {
    report(diagnostics, sourceFile, node, "UBG029", "A catch must first log its caught error using log, warn, or error.");
    return;
  }
  const call = first.expression;
  const method = ts.isIdentifier(call.expression) ? call.expression.text : ts.isPropertyAccessExpression(call.expression) ? call.expression.name.text : "";
  let referencesError = false;
  for (const argument of call.arguments) visit(argument, child => { if (ts.isIdentifier(child) && child.text === variable.text) referencesError = true; });
  if (!["log", "warn", "error", "logError", "logWarning"].includes(method) || !referencesError) {
    report(diagnostics, sourceFile, node, "UBG029", "A catch must first log its caught error using log, warn, or error.");
  }
}

const ignoredDirectoryNames = new Set([".artifacts", ".git", "coverage", "dist", "dist-types", "node_modules", "test-dist"]);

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
        diagnostics.push({ code: "UBG028", fileName: child, line: 1, column: 1, message: "A test or tests directory must be a sibling of src. Move it beneath the owning component, for example server/tests beside server/src." });
      }
      pending.push(child);
    }
  }
  return diagnostics.sort(compareDiagnostics);
}

function analyzeTypeScriptSource(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (policy.requireTypeScriptSources && /\.(?:js|mjs)$/i.test(sourceFile.fileName)) report(diagnostics, sourceFile, sourceFile, "UBG027", "JavaScript source files are forbidden; convert this file to TypeScript (.ts or .tsx).");
}

function analyzeTypeAliasSuffix(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTypeAliasSuffixT) return;
  visit(sourceFile, node => {
    if (ts.isTypeAliasDeclaration(node) && !node.name.text.endsWith("T")) report(diagnostics, sourceFile, node.name, "UBG026", "Type aliases must end with T; rename this alias to make its type-only role explicit.");
    else if ((ts.isInterfaceDeclaration(node) || ts.isClassDeclaration(node) || ts.isEnumDeclaration(node)) && node.name !== undefined && node.name.text.endsWith("T")) report(diagnostics, sourceFile, node.name, "UBG026", "The T suffix is reserved for type aliases; rename this interface, class, or enum without T.");
  });
}

interface TestOnlyTypeReference {
  readonly node: ts.Node;
  readonly usedOutsideTests: boolean;
  readonly definedInsideTests: boolean;
}

function collectTestOnlyTypeReferences(program: ts.Program, checker: ts.TypeChecker, policy: BuildGatesPolicy): readonly TestOnlyTypeReference[] {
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

function analyzeTestOnlyTypeReferences(sourceFile: ts.SourceFile, references: readonly TestOnlyTypeReference[], diagnostics: GateDiagnostic[]): void {
  for (const reference of references) {
    if (reference.node.getSourceFile() === sourceFile) report(diagnostics, sourceFile, reference.node, "UBG025", "This interface or type alias is referenced only by tests; define it under the sibling test or tests directory instead of production source.");
  }
}

function canonicalSymbol(symbol: ts.Symbol | undefined, checker: ts.TypeChecker): ts.Symbol | undefined {
  return symbol !== undefined && (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
}

function isProductionTypeSymbol(symbol: ts.Symbol): boolean {
  return symbol.declarations?.some(declaration => {
    const sourceFile = declaration.getSourceFile();
    return !sourceFile.isDeclarationFile && !isIgnoredSourceFile(sourceFile)
      && (ts.isInterfaceDeclaration(declaration) || ts.isTypeAliasDeclaration(declaration));
  }) === true;
}

function isIgnoredSourceFile(sourceFile: ts.SourceFile): boolean {
  return sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\");
}

function isTestDirectorySourceFile(sourceFile: ts.SourceFile | undefined): boolean {
  if (sourceFile === undefined) return false;
  let directory = path.dirname(sourceFile.fileName);
  while (directory !== path.dirname(directory)) {
    const name = path.basename(directory).toLowerCase();
    if ((name === "test" || name === "tests") && ts.sys.directoryExists(path.join(path.dirname(directory), "src"))) return true;
    directory = path.dirname(directory);
  }
  return false;
}

function analyzeTestFileLocation(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTestsUnderTestDirectory || !/\.(?:test|spec|case)\.[cm]?[jt]sx?$/i.test(sourceFile.fileName)) return;
  let directory = path.dirname(sourceFile.fileName);
  while (directory !== path.dirname(directory)) {
    const name = path.basename(directory).toLowerCase();
    if ((name === "test" || name === "tests") && ts.sys.directoryExists(path.join(path.dirname(directory), "src"))) return;
    directory = path.dirname(directory);
  }
  report(diagnostics, sourceFile, sourceFile, "UBG024", "Place test files beneath a test or tests directory that is a sibling of src; prefer the plural tests directory.");
}

function analyzeTestCaseModule(sourceFile: ts.SourceFile, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTestCaseModules || !/\.(?:test|spec|case)\.[cm]?[jt]sx?$/i.test(sourceFile.fileName)) return;
  const testCalls: ts.CallExpression[] = [];
  visit(sourceFile, node => {
    if (ts.isCallExpression(node) && isTestCaseCall(node)) testCalls.push(node);
  });
  const isCaseModule = /\.case\.[cm]?[jt]sx?$/i.test(sourceFile.fileName);
  if (!isCaseModule) {
    for (const call of testCalls) report(diagnostics, sourceFile, call, "UBG023", "Register test cases from one-test *.case.* modules; lifecycle *.test.* suites must not declare test cases directly.");
    return;
  }
  if (testCalls.length !== 1) {
    report(diagnostics, sourceFile, sourceFile, "UBG023", "A test case module must register exactly one test case.");
    return;
  }
  const metadata = findTestCaseMetadata(sourceFile);
  if (metadata === undefined) {
    report(diagnostics, sourceFile, testCalls[0], "UBG023", "Export TEST_CASE_METADATA with a title and prompt provenance for this test case.");
    return;
  }
  if (!hasValidTestCaseMetadata(metadata)) {
    report(diagnostics, sourceFile, metadata, "UBG023", "TEST_CASE_METADATA must contain a non-empty title and a prompt history array; history entries require when and text.");
  }
  if (!isMetadataTitle(testCalls[0].arguments[0])) report(diagnostics, sourceFile, testCalls[0], "UBG023", "Pass TEST_CASE_METADATA.title as the test title so prompt provenance is attached to the registered test.");
  if (!isWithinExportedFunction(testCalls[0])) report(diagnostics, sourceFile, testCalls[0], "UBG023", "Register the test from an exported function so a lifecycle suite can import it after shared setup is declared.");
}

function isTestCaseCall(node: ts.CallExpression): boolean {
  return ts.isIdentifier(node.expression) && (node.expression.text === "test" || node.expression.text === "it");
}

function findTestCaseMetadata(sourceFile: ts.SourceFile): ts.ObjectLiteralExpression | undefined {
  for (const statement of sourceFile.statements) {
    if (!ts.isVariableStatement(statement) || !statement.modifiers?.some(item => item.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || declaration.name.text !== "TEST_CASE_METADATA" || declaration.initializer === undefined) continue;
      return ts.isObjectLiteralExpression(declaration.initializer) ? declaration.initializer : undefined;
    }
  }
  return undefined;
}

function hasValidTestCaseMetadata(metadata: ts.ObjectLiteralExpression): boolean {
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

function isValidPromptHistoryEntry(value: ts.Expression): boolean {
  return ts.isObjectLiteralExpression(value) && isNonEmptyString(propertyValue(value, "when")) && isNonEmptyString(propertyValue(value, "text"));
}

function isPromptHistoryEntry(node: ts.Node): boolean {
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

function propertyValue(object: ts.ObjectLiteralExpression, name: string): ts.Expression | undefined {
  for (const property of object.properties) {
    if (!ts.isPropertyAssignment(property) || !ts.isIdentifier(property.name) || property.name.text !== name) continue;
    return property.initializer;
  }
  return undefined;
}

function isNonEmptyString(value: ts.Expression | undefined): boolean {
  return value !== undefined && ts.isStringLiteral(value) && value.text.trim().length > 0;
}

function isMetadataTitle(value: ts.Expression | undefined): boolean {
  return value !== undefined && ts.isPropertyAccessExpression(value) && ts.isIdentifier(value.expression) && value.expression.text === "TEST_CASE_METADATA" && value.name.text === "title";
}

function isWithinExportedFunction(node: ts.Node): boolean {
  let current: ts.Node | undefined = node.parent;
  while (current !== undefined) {
    if ((ts.isFunctionDeclaration(current) || ts.isVariableDeclaration(current)) && hasExportModifier(current)) return true;
    current = current.parent;
  }
  return false;
}

function hasExportModifier(node: ts.Node): boolean {
  if (ts.isFunctionDeclaration(node)) return node.modifiers?.some(item => item.kind === ts.SyntaxKind.ExportKeyword) === true;
  if (!ts.isVariableDeclaration(node)) return false;
  const statement = node.parent.parent;
  return ts.isVariableStatement(statement) && statement.modifiers?.some(item => item.kind === ts.SyntaxKind.ExportKeyword) === true;
}

function defineTypesArguments(node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): readonly ts.TypeNode[] {
  let name: ts.Node | undefined;
  let args: ts.NodeArray<ts.TypeNode> | undefined;
  if (ts.isTypeQueryNode(node)) { name = node.exprName; args = node.typeArguments; }
  else if (ts.isCallExpression(node)) { name = node.expression; args = node.typeArguments; }
  if (name === undefined || args === undefined) return [];
  return isDefineTypesReference(name, checker, bindings) ? args : [];
}

function isDefineTypesReference(name: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): boolean {
  const identifier = ts.isIdentifier(name) ? name : ts.isQualifiedName(name) ? name.right : ts.isPropertyAccessExpression(name) ? name.name : undefined;
  if (identifier === undefined) return false;
  const binding = ts.isIdentifier(name) ? bindingFor(name, checker, bindings) : undefined;
  return identifier.text === "defineTypes" || (binding?.moduleName === "@untrust/vv" && binding.exportedName === "defineTypes");
}

function analyzeDefineTypesField(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireDefineTypesFieldAlias) return;
  if (ts.isCallExpression(node) && isDefineTypesReference(node.expression, checker, bindings)) {
    const definitions = resolveDefinitionsObject(node.arguments[0], checker);
    if (definitions !== undefined && ts.isObjectLiteralExpression(definitions)) {
      for (const property of definitions.properties) {
        if (!ts.isPropertyAssignment(property)) continue;
        let value: ts.Expression = property.initializer;
        while (ts.isParenthesizedExpression(value) || ts.isAsExpression(value) || ts.isSatisfiesExpression(value) || ts.isTypeAssertionExpression(value)) value = value.expression;
        if (!ts.isIdentifier(value) && !ts.isPropertyAccessExpression(value)) report(diagnostics, sourceFile, value, "UBG020", "Define this VV runtime definition as a named value and reference it here.");
      }
    }
  }
  for (const arg of defineTypesArguments(node, checker, bindings)) {
    let definition: ts.TypeNode = arg;
    while (ts.isParenthesizedTypeNode(definition)) definition = definition.type;
    if (!ts.isTypeLiteralNode(definition)) continue;
    for (const member of definition.members) {
      if (!ts.isPropertySignature(member) || member.type === undefined) continue;
      if (containsInlineObjectType(member.type)) report(diagnostics, sourceFile, member.type, "UBG020", "Define a named type alias for this defineTypes field instead of an inline object type.");
    }
  }
}

function resolveDefinitionsObject(expression: ts.Expression | undefined, checker: ts.TypeChecker): ts.ObjectLiteralExpression | undefined {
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

function containsInlineObjectType(node: ts.Node): boolean {
  if (ts.isTypeLiteralNode(node) || ts.isMappedTypeNode(node)) return true;
  return ts.forEachChild(node, containsInlineObjectType) === true;
}

function analyzeBareFlag(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.disallowBareFlagName || !(ts.isIdentifier(node) || ts.isPrivateIdentifier(node) || (ts.isStringLiteral(node) && ts.isPropertyName(node) && 'name' in node.parent && node.parent.name === node))) return;
  if (node.text.replace(/^#/, "").toLowerCase() !== "flag") return;
  report(diagnostics, sourceFile, node, "UBG021", "The name 'flag' is non-descriptive; use a name that explains what the value represents and what each state means.");
}

function analyzeBooleanField(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.disallowBooleanFields || (!ts.isPropertyDeclaration(node) && !ts.isPropertySignature(node) && !(ts.isParameter(node) && ts.isParameterPropertyDeclaration(node, node.parent)))) return;
  const type = checker.getTypeAtLocation(node);
  const alternatives = type.isUnion() ? type.types.filter(item => (item.flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Null)) === 0) : [type];
  const isBoolean = alternatives.length > 0 && alternatives.every(item => (item.flags & ts.TypeFlags.BooleanLike) !== 0) && (alternatives.length > 1 || (alternatives[0].flags & ts.TypeFlags.Boolean) !== 0);
  if (!isBoolean || hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-BOOLEAN:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, node, "UBG022", "Boolean field obscures its states; prefer a domain enum. For a legacy boundary, add a reviewed UNTRUST-ALLOW-BOOLEAN justification.");
}

function analyzeDefineTypesReturnType(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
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
        report(diagnostics, sourceFile, node, "UBG019", "Define a type alias for ReturnType outside defineTypes type arguments and use the alias here.");
        return;
      }
    }
    parent = parent.parent;
  }
}

function analyzeQualifiedTypeof(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireQualifiedTypeofAlias || !ts.isTypeQueryNode(node) || !ts.isQualifiedName(node.exprName)) return;
  let parent: ts.Node = node.parent;
  while (ts.isParenthesizedTypeNode(parent)) parent = parent.parent;
  if (ts.isTypeAliasDeclaration(parent)) return;
  report(diagnostics, sourceFile, node, "UBG018", "Define a type alias for the qualified typeof query and use that alias here.");
}

function analyzeMemberLines(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.interfaceFieldPerLine) return;
  if (!ts.isInterfaceDeclaration(node) && !ts.isTypeLiteralNode(node) && !ts.isObjectLiteralExpression(node)) return;
  if (isPromptHistoryEntry(node)) {
    const start = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
    const end = sourceFile.getLineAndCharacterOfPosition(node.getEnd() - 1).line;
    if (start !== end) report(diagnostics, sourceFile, node, "UBG017", "Keep each prompt history entry on one line.");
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
      if (multiline) report(diagnostics, sourceFile, node, "UBG017", "This object is 60 characters or shorter; keep it on one line. For longer objects, put each member on its own line.");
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
    if (startLine <= previousEndLine) report(diagnostics, sourceFile, member, "UBG017", "Interface and object members must each occupy a separate line.");
    else if (isObject && startLine === opening.line) report(diagnostics, sourceFile, member, "UBG017", "The first object member must start on a new line after the opening brace.");
    else if (isObject && prefix !== requiredIndent) {
      const message = standaloneUnionBranch
        ? "Union variant fields must be indented four spaces beyond the union branch's line indentation."
        : "Object members must be indented two spaces beyond the opening brace's line indentation.";
      report(diagnostics, sourceFile, member, "UBG017", message);
    }
    previousEndLine = sourceFile.getLineAndCharacterOfPosition(member.getEnd() - 1).line;
  }
}

export function analyzeCompilerOptions(configPath: string, options: ts.CompilerOptions, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  const diagnostics: GateDiagnostic[] = [];
  const strictNullChecks = options.strictNullChecks === true || (options.strictNullChecks === undefined && options.strict === true);
  if (policy.requireStrictNullChecks && !strictNullChecks) {
    diagnostics.push(configurationDiagnostic(configPath, "strictNullChecks must be enabled for this project."));
  }
  if (policy.requireExactOptionalPropertyTypes && options.exactOptionalPropertyTypes !== true) {
    diagnostics.push(configurationDiagnostic(configPath, "exactOptionalPropertyTypes must be enabled for this project."));
  }
  return diagnostics;
}

function collectImportBindings(sourceFile: ts.SourceFile, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): Map<ts.Symbol, ImportBinding> {
  const bindings = new Map<ts.Symbol, ImportBinding>();
  const add = (identifier: ts.Identifier, moduleName: string, exportedName: string, forbidden: boolean): void => {
    const symbol = checker.getSymbolAtLocation(identifier);
    if (symbol !== undefined) bindings.set(symbol, { moduleName, exportedName, forbidden });
  };
  const walk = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const moduleName = node.moduleSpecifier.text;
      const rule = matchingImportRule(moduleName, sourceFile.fileName, policy.forbiddenImports);
      if (rule !== undefined) report(diagnostics, sourceFile, node.moduleSpecifier, "UBG004", "Import '" + moduleName + "' is forbidden: " + rule.message);
      const clause = node.importClause;
      if (clause?.name !== undefined) add(clause.name, moduleName, "default", rule !== undefined);
      if (clause?.namedBindings !== undefined && ts.isNamespaceImport(clause.namedBindings)) add(clause.namedBindings.name, moduleName, "", rule !== undefined);
      if (clause?.namedBindings !== undefined && ts.isNamedImports(clause.namedBindings)) {
        for (const element of clause.namedBindings.elements) add(element.name, moduleName, element.propertyName?.text ?? element.name.text, rule !== undefined);
      }
    }
    ts.forEachChild(node, walk);
  };
  walk(sourceFile);
  return bindings;
}

function visit(node: ts.Node, action: (node: ts.Node) => void): void {
  action(node);
  ts.forEachChild(node, child => visit(child, action));
}

function analyzeNullish(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  const isNull = node.kind === ts.SyntaxKind.NullKeyword;
  const isUndefined = ts.isIdentifier(node) && node.text === "undefined";
  if (!isNull && !isUndefined) return;
  if (!hasJustification(sourceFile, node, policy)) {
    report(diagnostics, sourceFile, node, "UBG001", node.getText(sourceFile) + " requires an immediately preceding '" + policy.nullishJustificationMarker + " <reason>' comment with at least " + policy.minimumJustificationCharacters + " characters.");
  }
}

function analyzeMemberState(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isPropertyDeclaration(node) || ts.isPrivateIdentifier(node.name)) return;
  const name = propertyName(node.name);
  if (name === undefined) {
    report(diagnostics, sourceFile, node.name, "UBG002", "Computed class property names are forbidden; use a Map for dynamic key-value state.");
    return;
  }
  if (policy.memberPrefix.length > 0 && !name.startsWith(policy.memberPrefix)) {
    report(diagnostics, sourceFile, node.name, "UBG002", "Class property '" + name + "' must start with '" + policy.memberPrefix + "'.");
    return;
  }
  const mutable = !hasModifier(node, ts.SyntaxKind.ReadonlyKeyword);
  if (mutable && !hasModifier(node, ts.SyntaxKind.PrivateKeyword) && !hasModifier(node, ts.SyntaxKind.StaticKeyword)) {
    report(diagnostics, sourceFile, node.name, "UBG002", "Mutable class property '" + name + "' must use ECMAScript #private state or be made readonly.");
  }
}

function analyzeVariableDeclaration(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isVariableDeclaration(node)) return;
  const declarations = node.parent;
  if (!ts.isVariableDeclarationList(declarations)) return;
  if ((declarations.flags & ts.NodeFlags.BlockScoped) === 0) {
    report(diagnostics, sourceFile, node.name, "UBG014", "'var' is forbidden. Use a typed const, or a typed let only when reassignment is necessary.");
    return;
  }
  if (node.type === undefined) {
    report(diagnostics, sourceFile, node.name, "UBG014", "Local const and let declarations require an explicit type annotation.");
    return;
  }
  if (policy.disallowStringLiteralVariableTypes && isStringLiteralType(node.type)) report(diagnostics, sourceFile, node.type, "UBG033", "A variable type must not be a string literal. Use string, or a named type alias when the value belongs to a closed vocabulary.");
  if (policy.disallowInlineLiteralUnionVariableTypes && isLiteralUnionType(node.type)) report(diagnostics, sourceFile, node.type, "UBG034", "Do not enumerate literal values in a variable type annotation. Define a named type alias or enum, then annotate the variable with that name.");
}

function isStringLiteralType(node: ts.TypeNode): boolean {
  return ts.isLiteralTypeNode(node) && ts.isStringLiteral(node.literal);
}

function isLiteralUnionType(node: ts.TypeNode): boolean {
  return ts.isUnionTypeNode(node) && node.types.length > 1 && node.types.every(isEnumLikeLiteralType);
}

function isEnumLikeLiteralType(node: ts.TypeNode): boolean {
  return ts.isLiteralTypeNode(node) && (ts.isStringLiteral(node.literal) || ts.isNumericLiteral(node.literal) || ts.isBigIntLiteral(node.literal));
}

function analyzeInlineImport(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireTopLevelImports) return;
  if (ts.isImportDeclaration(node) || ts.isImportEqualsDeclaration(node)) {
    if (node.parent !== sourceFile) report(diagnostics, sourceFile, node, "UBG035", "Imports must be declared at the top level of the file.");
    return;
  }
  if (ts.isImportTypeNode(node)) {
    report(diagnostics, sourceFile, node, "UBG035", "Inline import types are forbidden. Declare a top-level import type and reference its imported name.");
    return;
  }
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) report(diagnostics, sourceFile, node.expression, "UBG035", "Dynamic inline imports are forbidden. Declare a static import at the top of the file.");
}

function analyzeArrowFunction(sourceFile: ts.SourceFile, node: ts.Node, diagnostics: GateDiagnostic[]): void {
  if (!ts.isArrowFunction(node) || node.type === undefined) return;
  report(
    diagnostics,
    sourceFile,
    node.type,
    "UBG014",
    "Arrow functions must not declare a return type. Declare the function type at the variable or callback boundary and let the lambda infer its return type."
  );
}

function analyzeLocalArrowFunction(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!policy.requireModuleLevelFunctions || !ts.isArrowFunction(node)) return;
  const startLine: number = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
  const endLine: number = sourceFile.getLineAndCharacterOfPosition(node.getEnd()).line;
  if (endLine - startLine < 2 || isModuleLevelVariableArrow(node) || arrowUsesLexicalThis(node)) return;
  const declaration: ts.VariableDeclaration | undefined = assignedVariableDeclaration(node);
  const justificationNode: ts.Node = declaration ?? node;
  if (hasMarkedJustification(sourceFile, justificationNode, "UNTRUST-ALLOW-LOCAL-ARROW:", policy.minimumJustificationCharacters)) return;
  report(
    diagnostics,
    sourceFile,
    node,
    "UBG036",
    "Move local arrow functions longer than two lines that do not use lexical this to a module-level function declaration. Keeping one local is strongly discouraged; a genuinely compelling exception needs an immediately preceding UNTRUST-ALLOW-LOCAL-ARROW justification meeting the configured minimum length."
  );
}

function assignedVariableDeclaration(node: ts.ArrowFunction): ts.VariableDeclaration | undefined {
  let expression: ts.Expression = node;
  while (expression.parent !== undefined && (ts.isParenthesizedExpression(expression.parent) || ts.isAsExpression(expression.parent) || ts.isTypeAssertionExpression(expression.parent) || ts.isSatisfiesExpression(expression.parent))) expression = expression.parent;
  return ts.isVariableDeclaration(expression.parent) && expression.parent.initializer === expression ? expression.parent : undefined;
}

function isModuleLevelVariableArrow(node: ts.ArrowFunction): boolean {
  const declaration: ts.VariableDeclaration | undefined = assignedVariableDeclaration(node);
  if (!declaration || !ts.isVariableDeclarationList(declaration.parent) || !ts.isVariableStatement(declaration.parent.parent)) return false;
  return declaration.parent.parent.parent === node.getSourceFile();
}

function arrowUsesLexicalThis(node: ts.ArrowFunction): boolean {
  let usesThis: boolean = false;
  const visitArrowScope: (child: ts.Node) => void = (child: ts.Node): void => {
    if (child !== node && (ts.isClassLike(child) || (ts.isFunctionLike(child) && !ts.isArrowFunction(child)))) return;
    if (child.kind === ts.SyntaxKind.ThisKeyword) usesThis = true;
    child.forEachChild(visitArrowScope);
  };
  visitArrowScope(node.body);
  return usesThis;
}

function analyzeTryMethod(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, diagnostics: GateDiagnostic[]): void {
  if (!ts.isMethodDeclaration(node) && !ts.isMethodSignature(node) && !ts.isFunctionDeclaration(node)) return;
  if (node.name === undefined || !ts.isIdentifier(node.name) || !startsWithTry(node.name.text)) return;
  if (node.type === undefined || !isNeverthrowResult(node.type, checker, bindings)) {
    report(diagnostics, sourceFile, node.name, "UBG016", "Methods named tryXxx or TryXxx must explicitly return neverthrow Result<T, E> or ResultAsync<T, E>.");
  }
}

function startsWithTry(name: string): boolean {
  return name.startsWith("try") || name.startsWith("Try");
}

function isNeverthrowResult(type: ts.TypeNode, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): boolean {
  if (!ts.isTypeReferenceNode(type)) return false;
  if (ts.isIdentifier(type.typeName)) {
    const binding = bindingFor(type.typeName, checker, bindings);
    return binding?.moduleName === "neverthrow" && (binding.exportedName === "Result" || binding.exportedName === "ResultAsync");
  }
  if (!ts.isQualifiedName(type.typeName) || !ts.isIdentifier(type.typeName.left)) return false;
  const binding = bindingFor(type.typeName.left, checker, bindings);
  return binding?.moduleName === "neverthrow" && binding.exportedName.length === 0 && (type.typeName.right.text === "Result" || type.typeName.right.text === "ResultAsync");
}

function analyzeDynamicObjectAccess(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, diagnostics: GateDiagnostic[]): void {
  if (ts.isElementAccessExpression(node) && !isStaticKey(node.argumentExpression) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.expression), checker)) {
    report(diagnostics, sourceFile, node.argumentExpression, "UBG005", "Dynamic ordinary-object property access can enable prototype pollution. Use Map.get(), Map.set(), Map.has(), or Map.delete() instead.");
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.InKeyword && !isStaticKey(node.left) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.right), checker)) {
    report(diagnostics, sourceFile, node.left, "UBG005", "Dynamic ordinary-object property checks can enable prototype pollution. Use Map.has() instead.");
  }
}

function analyzeObjectComposition(sourceFile: ts.SourceFile, node: ts.Node, diagnostics: GateDiagnostic[]): void {
  if (ts.isSpreadAssignment(node)) report(diagnostics, sourceFile, node, "UBG006", "Object spread merging can copy dangerous keys and enable prototype pollution. Use a Map for dynamic key-value data, or construct a validated fixed-shape object explicitly.");
  if (ts.isForInStatement(node)) report(diagnostics, sourceFile, node.expression, "UBG006", "for...in is forbidden because inherited and arbitrary properties can be copied. Use Map iteration.");
  if (ts.isComputedPropertyName(node) && ts.isObjectLiteralExpression(node.parent) && !isStaticKey(node.expression)) report(diagnostics, sourceFile, node, "UBG006", "Dynamic object property creation can enable prototype pollution. Use Map.set() instead.");
  if (ts.isPropertyAccessExpression(node) && node.name.text === "__proto__") report(diagnostics, sourceFile, node.name, "UBG006", "Direct prototype access is forbidden.");
}

function analyzeCall(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!ts.isCallExpression(node)) return;
  const resolved = resolveCall(node.expression, checker, bindings);
  if (resolved?.forbiddenImport === true) return;
  const rule = policy.forbiddenCalls.find(candidate => candidate.symbol === resolved?.symbol);
  if (rule !== undefined) report(diagnostics, sourceFile, node.expression, "UBG003", "Call to '" + rule.symbol + "' is forbidden: " + rule.message);
  if (resolved?.symbol === "Object.hasOwn" && node.arguments.length >= 2 && !isStaticKey(node.arguments[1]) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.arguments[0]), checker)) {
    report(diagnostics, sourceFile, node.arguments[1], "UBG005", "Dynamic ordinary-object property checks can enable prototype pollution. Use Map.has() instead.");
  }
}

function resolveCall(expression: ts.Expression, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): { symbol: string; forbiddenImport: boolean } | undefined {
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

function bindingFor(identifier: ts.Identifier, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>): ImportBinding | undefined {
  const symbol = checker.getSymbolAtLocation(identifier);
  if (symbol === undefined) return undefined;
  const target = (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
  return bindings.get(symbol) ?? bindings.get(target);
}
function matchingImportRule(moduleName: string, fileName: string, rules: readonly ForbiddenImportRule[]): ForbiddenImportRule | undefined {
  return rules.find(rule => rule.module === moduleName && !rule.allowPaths?.some(pattern => matchesPath(fileName, pattern)));
}
function matchesPath(fileName: string, pattern: string): boolean {
  const normalized = fileName.split(path.sep).join("/");
  if (pattern.endsWith("/**")) return normalized.includes("/" + pattern.slice(0, -3) + "/");
  return normalized.endsWith("/" + pattern);
}
function hasJustification(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy): boolean {
  return hasMarkedJustification(sourceFile, node, policy.nullishJustificationMarker, policy.minimumJustificationCharacters);
}
function hasMarkedJustification(sourceFile: ts.SourceFile, node: ts.Node, marker: string, minimumLength: number): boolean {
  const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line;
  if (line === 0) return false;
  const previous = sourceFile.text.split(/\r?\n/)[line - 1].trim();
  if (!previous.startsWith("//")) return false;
  const text = previous.substring(2).trim();
  if (!text.startsWith(marker)) return false;
  return text.substring(marker.length).trim().length >= minimumLength;
}
function isStaticKey(node: ts.Expression | undefined): boolean {
  return node !== undefined && (ts.isStringLiteral(node) || ts.isNumericLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node));
}
function isIntrinsicIndexable(type: ts.Type, checker: ts.TypeChecker): boolean {
  if (checker.isArrayType(type) || checker.isTupleType(type) || (type.flags & ts.TypeFlags.StringLike) !== 0) return true;
  const name = type.getSymbol()?.getName();
  return name !== undefined && ["Uint8Array", "Uint16Array", "Uint32Array", "Int8Array", "Int16Array", "Int32Array", "Float32Array", "Float64Array"].includes(name);
}
function propertyName(name: ts.PropertyName): string | undefined {
  return ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNumericLiteral(name) ? name.text : undefined;
}
function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  return ts.canHaveModifiers(node) && ts.getModifiers(node)?.some((modifier: ts.Modifier) => modifier.kind === kind) === true;
}
function report(diagnostics: GateDiagnostic[], sourceFile: ts.SourceFile, node: ts.Node, code: GateCodeT, message: string): void {
  const position = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  diagnostics.push({ code, fileName: sourceFile.fileName, line: position.line + 1, column: position.character + 1, message });
}
function compareDiagnostics(left: GateDiagnostic, right: GateDiagnostic): number {
  return left.fileName.localeCompare(right.fileName) || left.line - right.line || left.column - right.column || left.code.localeCompare(right.code);
}
function configurationDiagnostic(configPath: string, message: string): GateDiagnostic {
  return { code: "UBG008", fileName: configPath, line: 1, column: 1, message: "BuildGates configuration error: " + message };
}
