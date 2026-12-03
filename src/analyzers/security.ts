import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { isGateEnabled } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { hasJustification, hasMarkedJustification, isStaticKey, isIntrinsicIndexable, propertyName, hasModifier, report } from "./shared.js";

export function analyzeRecordType(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireMapInsteadOfRecord) || !ts.isTypeReferenceNode(node) || !ts.isIdentifier(node.typeName) || node.typeName.text !== "Record" || hasMarkedJustification(sourceFile, node, "UNTRUST-ALLOW-RECORD:", policy.minimumJustificationCharacters)) return;
  report(diagnostics, sourceFile, node.typeName, GATE_CODES.security.recordType, "Record types are forbidden because they encourage dynamic ordinary-object keys and prototype-pollution risks. Use Map<key, value> instead.");
}

export function analyzeNullish(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.requireNullishJustification)) return;
  const isNull: boolean = node.kind === ts.SyntaxKind.NullKeyword;
  const isUndefined: boolean = ts.isIdentifier(node) && node.text === "undefined";
  if (!isNull && !isUndefined) return;
  if (isNull && isKnownNonNullObjectGuard(node)) return;
  if (isNullishInIsFunctionReturn(node)) return;
  if (isUndefined && isOptionalPropertyPresenceCheck(node as ts.Identifier)) return;
  if (isSpreadControlledLocalNullish(node)) return;
  if (!hasJustification(sourceFile, node, policy)) {
    const stringAdvice: string = isNullishStringDeclaration(node)
      ? " For string-typed values, an empty string can avoid nullish state when the domain otherwise forbids empty strings."
      : "";
    report(diagnostics, sourceFile, node, GATE_CODES.security.nullishJustification, node.getText(sourceFile) + " requires an immediately preceding '" + policy.nullishJustificationMarker + " <reason>' comment with at least " + policy.minimumJustificationCharacters + " characters." + stringAdvice);
  }
}

function isOptionalPropertyPresenceCheck(undefinedNode: ts.Identifier): boolean {
  const comparison: ts.Node = undefinedNode.parent;
  return ts.isBinaryExpression(comparison)
    && comparison.right === undefinedNode
    && comparison.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken
    && ts.isPropertyAccessExpression(comparison.left);
}

function isNullishStringDeclaration(node: ts.Node): boolean {
  let declaration: ts.Node | undefined = node.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (declaration !== undefined && !ts.isVariableDeclaration(declaration) && !ts.isFunctionLike(declaration)) declaration = declaration.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (declaration === undefined || !ts.isVariableDeclaration(declaration) || declaration.type === undefined || !ts.isUnionTypeNode(declaration.type)) return false;
  return declaration.type.types.some((type: ts.TypeNode): boolean => type.kind === ts.SyntaxKind.StringKeyword);
}

function isSpreadControlledLocalNullish(node: ts.Node): boolean {
  let declaration: ts.Node | undefined = node.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (declaration !== undefined && !ts.isVariableDeclaration(declaration) && !ts.isFunctionLike(declaration)) declaration = declaration.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (declaration === undefined || !ts.isVariableDeclaration(declaration) || !ts.isIdentifier(declaration.name)) return false;

  let functionNode: ts.Node | undefined = declaration.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (functionNode !== undefined && !ts.isFunctionLike(functionNode)) functionNode = functionNode.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (functionNode === undefined || !ts.isFunctionLike(functionNode)) return false;

  const localName: string = declaration.name.text;
  return hasSpreadControlledNullish(functionNode, functionNode, localName);
}

function hasSpreadControlledNullish(candidate: ts.Node, functionNode: ts.Node, localName: string): boolean {
  if (candidate !== functionNode && ts.isFunctionLike(candidate)) return false;
  if (ts.isSpreadAssignment(candidate) && isExplicitConditionalObjectSpread(candidate.expression)) {
    const conditional: ts.ConditionalExpression = unwrapExpression(candidate.expression) as ts.ConditionalExpression;
    if (containsIdentifier(conditional.condition, localName)) return true;
  }
  return candidate.getChildren().some((child: ts.Node): boolean => hasSpreadControlledNullish(child, functionNode, localName));
}

function containsIdentifier(node: ts.Node, name: string): boolean {
  if (ts.isIdentifier(node) && node.text === name) return true;
  let found: boolean = false;
  ts.forEachChild(node, (child: ts.Node): void => {
    if (!found && containsIdentifier(child, name)) found = true;
  });
  return found;
}

function isKnownNonNullObjectGuard(nullNode: ts.Node): boolean {
  const nullComparison: ts.Node = nullNode.parent;
  if (!ts.isBinaryExpression(nullComparison)
    || nullComparison.right !== nullNode
    || (nullComparison.operatorToken.kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken && nullComparison.operatorToken.kind !== ts.SyntaxKind.ExclamationEqualsToken)
    || !ts.isIdentifier(nullComparison.left)) return false;

  const guardedName: string = nullComparison.left.text;
  let nullCheckExpression: ts.Expression = nullComparison;
  while (ts.isParenthesizedExpression(nullCheckExpression.parent) && nullCheckExpression.parent.expression === nullCheckExpression) {
    nullCheckExpression = nullCheckExpression.parent;
  }
  const conjunction: ts.Node = nullCheckExpression.parent;
  if (!ts.isBinaryExpression(conjunction)
    || conjunction.operatorToken.kind !== ts.SyntaxKind.AmpersandAmpersandToken
    || conjunction.right !== nullCheckExpression) return false;

  return isObjectTypeComparison(conjunction.left, guardedName);
}

function isObjectTypeComparison(expression: ts.Expression, guardedName: string): boolean {
  const comparison: ts.Expression = unwrapExpression(expression);
  if (!ts.isBinaryExpression(comparison) || comparison.operatorToken.kind !== ts.SyntaxKind.EqualsEqualsEqualsToken) return false;

  const typeOfExpression: ts.Expression = unwrapExpression(comparison.left);
  const objectValue: ts.Expression = unwrapExpression(comparison.right);
  return ts.isTypeOfExpression(typeOfExpression)
    && ts.isIdentifier(typeOfExpression.expression)
    && typeOfExpression.expression.text === guardedName
    && ts.isStringLiteral(objectValue)
    && objectValue.text === "object";
}

function isNullishInIsFunctionReturn(node: ts.Node): boolean {
  let returnStatement: ts.Node | undefined = node.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (returnStatement !== undefined && !ts.isReturnStatement(returnStatement)) {
    if (ts.isFunctionLike(returnStatement)) return false;
    returnStatement = returnStatement.parent;
  }

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (returnStatement === undefined || !ts.isReturnStatement(returnStatement)) return false;

  let functionNode: ts.Node | undefined = returnStatement.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (functionNode !== undefined && !ts.isFunctionLike(functionNode)) functionNode = functionNode.parent;
  return functionNode !== undefined && isIsPrefixedFunction(functionNode);
}

function isIsPrefixedFunction(node: ts.Node): boolean {
  if (!ts.isFunctionLike(node)) return false;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  const declaredName: ts.Identifier | undefined = "name" in node && node.name !== undefined && ts.isIdentifier(node.name) ? node.name : undefined;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (declaredName !== undefined) return declaredName.text.startsWith("is");
  if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
    const declaration: ts.Node = node.parent;
    if (ts.isVariableDeclaration(declaration) && ts.isIdentifier(declaration.name)) return declaration.name.text.startsWith("is");
  }
  return false;
}

export function analyzeMemberState(sourceFile: ts.SourceFile, node: ts.Node, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.enforceMemberState)) return;
  if (!ts.isPropertyDeclaration(node) || ts.isPrivateIdentifier(node.name)) return;
  const name: string | undefined = propertyName(node.name);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (name === undefined) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.security.memberState, "Computed class property names are forbidden; use a Map for dynamic key-value state.");
    return;
  }
  if (policy.memberPrefix.length > 0 && !name.startsWith(policy.memberPrefix)) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.security.memberState, "Class property '" + name + "' must start with '" + policy.memberPrefix + "'.");
    return;
  }
  const mutable: boolean = !hasModifier(node, ts.SyntaxKind.ReadonlyKeyword);
  if (mutable && !hasModifier(node, ts.SyntaxKind.PrivateKeyword) && !hasModifier(node, ts.SyntaxKind.StaticKeyword)) {
    report(diagnostics, sourceFile, node.name, GATE_CODES.security.memberState, "Mutable class property '" + name + "' must use ECMAScript #private state or be made readonly.");
  }
}

export function analyzeDynamicObjectAccess(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.disallowDynamicObjectAccess)) return;
  if (ts.isElementAccessExpression(node) && !isStaticKey(node.argumentExpression) && !isHardcodedLoopKey(sourceFile, node.argumentExpression) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.expression), checker)) {
    report(diagnostics, sourceFile, node.argumentExpression, GATE_CODES.security.dynamicObjectAccess, "Dynamic ordinary-object property access can enable prototype pollution. Use Map.get(), Map.set(), Map.has(), or Map.delete() instead.");
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.InKeyword && !isStaticKey(node.left) && !isHardcodedEveryKey(checker, node.left) && !isIntrinsicIndexable(checker.getTypeAtLocation(node.right), checker)) {
    report(diagnostics, sourceFile, node.left, GATE_CODES.security.dynamicObjectAccess, "Dynamic ordinary-object property checks can enable Map.has() instead.");
  }
}

function isHardcodedEveryKey(checker: ts.TypeChecker, keyExpression: ts.Expression): boolean {
  if (!ts.isIdentifier(keyExpression)) return false;
  const keySymbol: ts.Symbol | undefined = checker.getSymbolAtLocation(keyExpression);

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (keySymbol === undefined) return false;

  let callback: ts.Node | undefined = keyExpression.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (callback !== undefined && !ts.isFunctionLike(callback)) callback = callback.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (callback === undefined || !ts.isFunctionLike(callback) || callback.parameters.length === 0) return false;
  const firstParameter: ts.ParameterDeclaration = callback.parameters[0];
  if (!ts.isIdentifier(firstParameter.name) || checker.getSymbolAtLocation(firstParameter.name) !== keySymbol) return false;

  const call: ts.Node = callback.parent;
  if (!ts.isCallExpression(call) || call.arguments[0] !== callback || !ts.isPropertyAccessExpression(call.expression) || call.expression.name.text !== "every") return false;
  const listExpression: ts.Expression = call.expression.expression;
  if (!ts.isIdentifier(listExpression)) return false;
  const listSymbol: ts.Symbol | undefined = checker.getSymbolAtLocation(listExpression);
  const declaration: ts.Declaration | undefined = listSymbol?.valueDeclaration;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (declaration === undefined || !ts.isVariableDeclaration(declaration) || declaration.initializer === undefined) return false;
  const declarationList: ts.Node = declaration.parent;
  return ts.isVariableDeclarationList(declarationList)
    && (declarationList.flags & ts.NodeFlags.Const) !== 0
    && isHardcodedStringList(declaration.initializer);
}

function isHardcodedLoopKey(sourceFile: ts.SourceFile, keyExpression: ts.Expression | undefined): boolean {

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (keyExpression === undefined || !ts.isIdentifier(keyExpression)) return false;
  let ancestor: ts.Node | undefined = keyExpression.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (ancestor !== undefined && !ts.isForOfStatement(ancestor)) ancestor = ancestor.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (ancestor === undefined || !ts.isForOfStatement(ancestor) || !isHardcodedStringList(ancestor.expression)) return false;
  if (!ts.isVariableDeclarationList(ancestor.initializer) || (ancestor.initializer.flags & ts.NodeFlags.Const) === 0) return false;
  if (!ancestor.initializer.declarations.some((declaration: ts.VariableDeclaration): boolean => ts.isIdentifier(declaration.name) && declaration.name.text === keyExpression.text)) return false;
  let current: ts.Node | undefined = keyExpression.parent;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  while (current !== undefined && current !== ancestor) {
    if (current === ancestor.statement) return true;
    current = current.parent;
  }
  return false;
}

function isHardcodedStringList(expression: ts.Expression): boolean {
  const unwrapped: ts.Expression = unwrapExpression(expression);
  return ts.isArrayLiteralExpression(unwrapped)
    && unwrapped.elements.length > 0
    && unwrapped.elements.every((element: ts.Expression): boolean => ts.isStringLiteral(element) || ts.isNoSubstitutionTemplateLiteral(element));
}

export function analyzeObjectComposition(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  if (!isGateEnabled(policy.disallowObjectComposition)) return;
  if (ts.isSpreadAssignment(node) && !isExplicitConditionalObjectSpread(node.expression) && !isKnownFixedObjectSpread(node.expression, checker)) report(diagnostics, sourceFile, node, GATE_CODES.security.objectComposition, "Object spread merging can copy dangerous keys and enable prototype pollution. Use a Map for dynamic key-value data, or construct a validated fixed-shape object explicitly.");
  if (ts.isForInStatement(node)) report(diagnostics, sourceFile, node.expression, GATE_CODES.security.objectComposition, "for...in is forbidden because inherited and arbitrary properties can be copied. Use Map iteration.");
  if (ts.isComputedPropertyName(node) && ts.isObjectLiteralExpression(node.parent) && !isStaticKey(node.expression)) report(diagnostics, sourceFile, node, GATE_CODES.security.objectComposition, "Dynamic object property creation can enable prototype pollution. Use Map.set() instead.");
  if (ts.isPropertyAccessExpression(node) && node.name.text === "__proto__") report(diagnostics, sourceFile, node.name, GATE_CODES.security.objectComposition, "Direct prototype access is forbidden.");
}

function isKnownFixedObjectSpread(expression: ts.Expression, checker: ts.TypeChecker): boolean {
  if (!ts.isIdentifier(expression)) return false;
  const symbol: ts.Symbol | undefined = checker.getSymbolAtLocation(expression);
  const declaration: ts.Declaration | undefined = symbol?.valueDeclaration;

  // UNTRUST-ALLOW-NULLISH: This analyzer must recognize nullish source tokens so it can detect, explain, and prevent the unsafe nullish patterns covered by this security rule.
  if (declaration === undefined || !ts.isVariableDeclaration(declaration) || declaration.initializer === undefined) return false;
  const declarationList: ts.Node = declaration.parent;
  if (!ts.isVariableDeclarationList(declarationList) || (declarationList.flags & ts.NodeFlags.Const) === 0) return false;
  return isExplicitObjectLiteral(declaration.initializer);
}

function isExplicitConditionalObjectSpread(expression: ts.Expression): boolean {
  while (ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isTypeAssertionExpression(expression) || ts.isNonNullExpression(expression)) expression = expression.expression;
  if (!ts.isConditionalExpression(expression)) return false;
  return isExplicitObjectLiteral(unwrapExpression(expression.whenTrue)) && isExplicitObjectLiteral(unwrapExpression(expression.whenFalse));
}

function unwrapExpression(expression: ts.Expression): ts.Expression {
  let unwrapped: ts.Expression = expression;
  while (ts.isParenthesizedExpression(unwrapped) || ts.isAsExpression(unwrapped) || ts.isTypeAssertionExpression(unwrapped) || ts.isNonNullExpression(unwrapped)) unwrapped = unwrapped.expression;
  return unwrapped;
}

function isExplicitObjectLiteral(expression: ts.Expression): boolean {
  if (!ts.isObjectLiteralExpression(expression)) return false;
  return expression.properties.every(isSafeObjectProperty);
}

function isSafeObjectProperty(property: ts.ObjectLiteralElementLike): boolean {
  if (ts.isShorthandPropertyAssignment(property)) return property.name.text !== "__proto__";
  if (!ts.isPropertyAssignment(property)) return false;
  const name: ts.PropertyName = property.name;
  if (!ts.isIdentifier(name) && !ts.isStringLiteral(name) && !ts.isNumericLiteral(name)) return false;
  return name.text !== "__proto__";
}
