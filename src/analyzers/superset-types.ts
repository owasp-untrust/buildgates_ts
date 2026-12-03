import fs from "node:fs";
import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { isGateEnabled } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { report } from "./shared.js";

interface BuildGateMessages {
  readonly nullishSupersetType: string;
}

interface TypeProperty {
  readonly name: string;
  readonly optionality: "optional" | "required";
  readonly type: ts.Type;
}

interface TypeVariant {
  readonly name: string;
  readonly discriminator: string;
  readonly value: string;
  readonly properties: ReadonlySet<string>;
}

interface SwitchSearch {
  readonly declaration: ts.Declaration;
  readonly targetSymbol: ts.Symbol;
  readonly properties: ReadonlyMap<string, TypeProperty>;
  readonly optionalProperties: ReadonlySet<string>;
  readonly checker: ts.TypeChecker;
  result?: SupersetEvidence;
}

interface SupersetEvidence {
  readonly declaration: ts.Declaration;
  readonly name: string;
  readonly evidence: string;
  readonly discriminator: string;
  readonly variants: readonly TypeVariant[];
  readonly properties: ReadonlyMap<string, ReadonlySet<string>>;
  readonly sharedProperties: readonly string[];
}

const BUILD_GATE_MESSAGES: BuildGateMessages = JSON.parse(fs.readFileSync(new URL("../../messages.json", import.meta.url), "utf8")) as BuildGateMessages;

function isPresent<T>(value: T | undefined): value is T {
  // UNTRUST-ALLOW-NULLISH: This AST analyzer must branch on TypeScript API values that may be absent so it can validate declaration shapes without treating omissions as evidence.
  return value !== undefined;
}

export function analyzeSupersetTypes(program: ts.Program, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  if (!isGateEnabled(policy.detectSupersetTypes)) return [];
  const checker: ts.TypeChecker = program.getTypeChecker();
  const declarations: ts.Declaration[] = collectTypeDeclarations(program);
  const diagnostics: GateDiagnostic[] = [];
  for (const declaration of declarations) {
    const evidence: SupersetEvidence | undefined = inheritanceEvidence(declaration, declarations, checker)
      ?? validationEvidence(declaration, declarations, program, checker);
    if (isPresent(evidence)) reportSuperset(diagnostics, evidence);
  }
  return diagnostics;
}

function collectTypeDeclarations(program: ts.Program): ts.Declaration[] {
  const declarations: ts.Declaration[] = [];
  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile || sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\")) continue;
    for (const statement of sourceFile.statements) {
      if ((ts.isInterfaceDeclaration(statement) || ts.isClassDeclaration(statement)) && isPresent(statement.name)) declarations.push(statement);
      else if (ts.isTypeAliasDeclaration(statement) && ts.isTypeLiteralNode(statement.type)) declarations.push(statement);
    }
  }
  return declarations;
}

function declarationName(declaration: ts.Declaration): string {
  if (ts.isInterfaceDeclaration(declaration) || ts.isClassDeclaration(declaration) || ts.isTypeAliasDeclaration(declaration)) return declaration.name?.text ?? "UnknownType";
  return "UnknownType";
}

function declarationSymbol(declaration: ts.Declaration, checker: ts.TypeChecker): ts.Symbol | undefined {
  if (!ts.isInterfaceDeclaration(declaration) && !ts.isClassDeclaration(declaration) && !ts.isTypeAliasDeclaration(declaration)) return;
  const name: ts.Identifier | undefined = declaration.name;
  if (!isPresent(name)) return;
  return canonicalSymbol(checker.getSymbolAtLocation(name), checker);
}

function canonicalSymbol(symbol: ts.Symbol | undefined, checker: ts.TypeChecker): ts.Symbol | undefined {
  if (!isPresent(symbol)) return;
  return (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
}

function declaredProperties(declaration: ts.Declaration, checker: ts.TypeChecker): ReadonlyMap<string, TypeProperty> {
  const properties: Map<string, TypeProperty> = new Map<string, TypeProperty>();
  let members: readonly ts.Node[] = [];
  if (ts.isTypeAliasDeclaration(declaration) && ts.isTypeLiteralNode(declaration.type)) members = declaration.type.members;
  else if (ts.isInterfaceDeclaration(declaration) || ts.isClassDeclaration(declaration)) members = declaration.members;
  for (const member of members) {
    if (!ts.isPropertySignature(member) && !ts.isPropertyDeclaration(member)) continue;
    if (!isPresent(member.name) || !ts.isIdentifier(member.name) && !ts.isStringLiteral(member.name)) continue;
    properties.set(member.name.text, {
      name: member.name.text,
      optionality: isPresent(member.questionToken) ? "optional" : "required",
      type: checker.getTypeAtLocation(member)
    });
  }
  if (ts.isClassDeclaration(declaration)) addConstructorParameterProperties(declaration, checker, properties);
  return properties;
}

function addConstructorParameterProperties(declaration: ts.ClassDeclaration, checker: ts.TypeChecker, properties: Map<string, TypeProperty>): void {
  for (const member of declaration.members) {
    if (!ts.isConstructorDeclaration(member)) continue;
    for (const parameter of member.parameters) {
      if (!isParameterProperty(parameter) || !ts.isIdentifier(parameter.name)) continue;
      properties.set(parameter.name.text, {
        name: parameter.name.text,
        optionality: isPresent(parameter.questionToken) ? "optional" : "required",
        type: checker.getTypeAtLocation(parameter)
      });
    }
  }
}

function isParameterProperty(parameter: ts.ParameterDeclaration): boolean {
  if (!ts.canHaveModifiers(parameter)) return false;
  const modifiers: readonly ts.ModifierLike[] = ts.getModifiers(parameter) ?? [];
  for (const modifier of modifiers) {
    if (modifier.kind === ts.SyntaxKind.PublicKeyword
      || modifier.kind === ts.SyntaxKind.PrivateKeyword
      || modifier.kind === ts.SyntaxKind.ProtectedKeyword
      || modifier.kind === ts.SyntaxKind.ReadonlyKeyword) return true;
  }
  return false;
}

function stringLiteralValues(type: ts.Type): readonly string[] {
  if (type.isUnion()) return type.types.flatMap(stringLiteralValues);
  return (type.flags & ts.TypeFlags.StringLiteral) !== 0 ? [(type as ts.StringLiteralType).value] : [];
}

function extendsDeclaration(candidate: ts.Declaration, base: ts.Declaration, checker: ts.TypeChecker): boolean {
  if (!ts.isInterfaceDeclaration(candidate) && !ts.isClassDeclaration(candidate)) return false;
  const baseSymbol: ts.Symbol | undefined = declarationSymbol(base, checker);
  for (const heritage of candidate.heritageClauses ?? []) {
    if (heritage.token !== ts.SyntaxKind.ExtendsKeyword) continue;
    for (const type of heritage.types) {
      const derivedSymbol: ts.Symbol | undefined = canonicalSymbol(checker.getSymbolAtLocation(type.expression), checker);
      if (isPresent(baseSymbol) && derivedSymbol === baseSymbol) return true;
    }
  }
  return false;
}

function inheritanceEvidence(base: ts.Declaration, declarations: readonly ts.Declaration[], checker: ts.TypeChecker): SupersetEvidence | undefined {
  const baseProperties: ReadonlyMap<string, TypeProperty> = declaredProperties(base, checker);
  const optionalProperties: readonly string[] = Array.from(baseProperties.values()).filter((item: TypeProperty): boolean => item.optionality === "optional").map((item: TypeProperty): string => item.name);
  if (optionalProperties.length < 2) return;
  const discriminators: readonly TypeProperty[] = Array.from(baseProperties.values()).filter((item: TypeProperty): boolean => stringLiteralValues(item.type).length > 1);
  const derived: readonly ts.Declaration[] = declarations.filter((candidate: ts.Declaration): boolean => candidate !== base && extendsDeclaration(candidate, base, checker));
  for (const discriminator of discriminators) {
    const variants: TypeVariant[] = inheritanceVariants(derived, discriminator, optionalProperties, checker);
    const evidence: SupersetEvidence | undefined = evidenceForPromotedProperties(base, discriminator.name, variants, baseProperties);
    if (isPresent(evidence)) return evidence;
  }
  return;
}

function inheritanceVariants(derived: readonly ts.Declaration[], discriminator: TypeProperty, optionalProperties: readonly string[], checker: ts.TypeChecker): TypeVariant[] {
  const variants: TypeVariant[] = [];
  const values: Set<string> = new Set<string>();
  for (const declaration of derived) {
    const properties: ReadonlyMap<string, TypeProperty> = declaredProperties(declaration, checker);
    const discriminatorProperty: TypeProperty | undefined = properties.get(discriminator.name);
    if (!isPresent(discriminatorProperty)) continue;
    const literalValues: readonly string[] = stringLiteralValues(discriminatorProperty.type);
    if (literalValues.length !== 1 || values.has(literalValues[0]!)) continue;
    const promotedProperties: Set<string> = new Set<string>();
    for (const propertyName of optionalProperties) {
      const property: TypeProperty | undefined = properties.get(propertyName);
      if (isPresent(property) && property.optionality === "required") promotedProperties.add(propertyName);
    }
    if (promotedProperties.size === 0) continue;
    values.add(literalValues[0]!);
    variants.push({
      name: declarationName(declaration),
      discriminator: discriminator.name,
      value: literalValues[0]!,
      properties: promotedProperties
    });
  }
  return variants;
}

function evidenceForPromotedProperties(base: ts.Declaration, discriminator: string, variants: readonly TypeVariant[], baseProperties: ReadonlyMap<string, TypeProperty>): SupersetEvidence | undefined {
  if (variants.length < 2) return;
  const propertyVariants: Map<string, Set<string>> = new Map<string, Set<string>>();
  for (const variant of variants) {
    for (const property of variant.properties) {
      const names: Set<string> = propertyVariants.get(property) ?? new Set<string>();
      names.add(variant.name);
      propertyVariants.set(property, names);
    }
  }
  const applicabilityPatterns: Set<string> = new Set<string>();
  for (const names of propertyVariants.values()) applicabilityPatterns.add(Array.from(names).sort().join("|"));
  if (propertyVariants.size < 2 || applicabilityPatterns.size < 2) return;
  const sharedProperties: string[] = Array.from(baseProperties.values()).filter((item: TypeProperty): boolean => item.optionality === "required").map((item: TypeProperty): string => item.name);
  return {
    declaration: base,
    name: declarationName(base),
    evidence: "Derived variants promote distinct optional base properties to required fields.",
    discriminator,
    variants,
    properties: propertyVariants,
    sharedProperties: sharedPropertyNames(baseProperties, propertyVariants, variants, sharedProperties)
  };
}

function validationEvidence(declaration: ts.Declaration, declarations: readonly ts.Declaration[], program: ts.Program, checker: ts.TypeChecker): SupersetEvidence | undefined {
  const properties: ReadonlyMap<string, TypeProperty> = declaredProperties(declaration, checker);
  const optionalPropertyNames: ReadonlySet<string> = new Set<string>(Array.from(properties.values()).filter((item: TypeProperty): boolean => item.optionality === "optional").map((item: TypeProperty): string => item.name));
  if (optionalPropertyNames.size < 2) return;
  const symbol: ts.Symbol | undefined = declarationSymbol(declaration, checker);
  if (!isPresent(symbol)) return;
  const switchEvidence: SupersetEvidence | undefined = switchValidationEvidence(declaration, symbol, properties, optionalPropertyNames, program, checker);
  if (isPresent(switchEvidence)) return switchEvidence;
  return constructorValidationEvidence(declaration, properties, optionalPropertyNames, checker);
}

function switchValidationEvidence(declaration: ts.Declaration, targetSymbol: ts.Symbol, properties: ReadonlyMap<string, TypeProperty>, optionalProperties: ReadonlySet<string>, program: ts.Program, checker: ts.TypeChecker): SupersetEvidence | undefined {
  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile || sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\")) continue;
    const search: SwitchSearch = {
      declaration,
      targetSymbol,
      properties,
      optionalProperties,
      checker
    };
    findSwitchEvidence(sourceFile, search);
    if (isPresent(search.result)) return search.result;
  }
  return;
}

function findSwitchEvidence(node: ts.Node, search: SwitchSearch): void {
  if (isPresent(search.result)) return;
  if (ts.isSwitchStatement(node) && ts.isPropertyAccessExpression(node.expression) && ts.isIdentifier(node.expression.expression)) {
    const parameter: ts.Identifier = node.expression.expression;
    const parameterType: ts.Type = search.checker.getTypeAtLocation(parameter);
    const parameterSymbol: ts.Symbol | undefined = canonicalSymbol(parameterType.aliasSymbol ?? parameterType.getSymbol(), search.checker);
    if (parameterSymbol === search.targetSymbol) {
      const discriminator: string = node.expression.name.text;
      if (search.properties.has(discriminator)) {
        const variants: TypeVariant[] = switchVariants(node, parameter, discriminator, search.optionalProperties);
        const evidence: SupersetEvidence | undefined = evidenceForValidationProperties(search.declaration, discriminator, variants, search.properties, "Discriminator branches require applicable fields and prohibit fields belonging to other variants.");
        if (isPresent(evidence)) search.result = evidence;
      }
    }
  }
  node.forEachChild((child: ts.Node) => findSwitchEvidence(child, search));
}

function switchVariants(statement: ts.SwitchStatement, parameter: ts.Identifier, discriminator: string, optionalProperties: ReadonlySet<string>): TypeVariant[] {
  const variants: TypeVariant[] = [];
  for (const clause of statement.caseBlock.clauses) {
    if (!ts.isCaseClause(clause) || !ts.isStringLiteral(clause.expression)) continue;
    const required: Set<string> = new Set<string>();
    const prohibited: Set<string> = new Set<string>();
    for (const child of clause.statements) collectPropertyPresenceChecks(child, parameter.text, optionalProperties, required, prohibited);
    if (required.size === 0 || prohibited.size === 0) continue;
    variants.push({
      name: clause.expression.text,
      discriminator,
      value: clause.expression.text,
      properties: required
    });
    for (const property of prohibited) {
      if (!optionalProperties.has(property)) continue;
      const variant: TypeVariant = variants.at(-1)!;
      (variant as { properties: ReadonlySet<string> }).properties = new Set<string>([...variant.properties, `!${property}`]);
    }
  }
  return variants;
}

function collectPropertyPresenceChecks(node: ts.Node, parameterName: string, optionalProperties: ReadonlySet<string>, required: Set<string>, prohibited: Set<string>): void {
  if (ts.isFunctionLike(node) && !ts.isArrowFunction(node) && !ts.isFunctionExpression(node)) return;
  if (ts.isBinaryExpression(node)) {
    const check: PropertyPresenceCheckT | undefined = propertyPresenceCheck(node, parameterName, optionalProperties);
    if (isPresent(check)) (check.presence === "present" ? required : prohibited).add(check.name);
  }
  node.forEachChild((child: ts.Node) => collectPropertyPresenceChecks(child, parameterName, optionalProperties, required, prohibited));
}

interface PropertyPresenceCheck {
  readonly name: string;
  readonly presence: "present" | "absent";
}
type PropertyPresenceCheckT = PropertyPresenceCheck;

function propertyPresenceCheck(expression: ts.BinaryExpression, parameterName: string, optionalProperties: ReadonlySet<string>): PropertyPresenceCheckT | undefined {
  const leftProperty: string | undefined = propertyOnParameter(expression.left, parameterName);
  const rightProperty: string | undefined = propertyOnParameter(expression.right, parameterName);
  const property: string | undefined = leftProperty ?? rightProperty;
  const other: ts.Expression = isPresent(leftProperty) ? expression.right : expression.left;
  if (!isPresent(property) || !optionalProperties.has(property) || !isUndefinedExpression(other)) return;
  if (expression.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken) return { name: property, presence: "present" };
  if (expression.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken) return { name: property, presence: "absent" };
  return;
}

function propertyOnParameter(expression: ts.Expression, parameterName: string): string | undefined {
  if (ts.isPropertyAccessExpression(expression) && ts.isIdentifier(expression.expression) && expression.expression.text === parameterName) return expression.name.text;
  return;
}

function isUndefinedExpression(expression: ts.Expression): boolean {
  return ts.isIdentifier(expression) && expression.text === "undefined";
}

function evidenceForValidationProperties(declaration: ts.Declaration, discriminator: string, variants: readonly TypeVariant[], properties: ReadonlyMap<string, TypeProperty>, evidenceText: string): SupersetEvidence | undefined {
  if (variants.length < 2) return;
  const mapped: Map<string, Set<string>> = new Map<string, Set<string>>();
  for (const variant of variants) {
    for (const property of variant.properties) {
      if (property.startsWith("!")) continue;
      const names: Set<string> = mapped.get(property) ?? new Set<string>();
      names.add(variant.name);
      mapped.set(property, names);
    }
  }
  const patterns: Set<string> = new Set<string>();
  mapped.forEach((names: Set<string>) => patterns.add(Array.from(names).sort().join("|")));
  if (mapped.size < 2 || patterns.size < 2) return;
  const sharedProperties: string[] = Array.from(properties.values()).filter((item: TypeProperty): boolean => item.optionality === "required").map((item: TypeProperty): string => item.name).sort();
  return {
    declaration,
    name: declarationName(declaration),
    evidence: evidenceText,
    discriminator,
    variants,
    properties: mapped,
    sharedProperties: sharedPropertyNames(properties, mapped, variants, sharedProperties)
  };
}

function sharedPropertyNames(properties: ReadonlyMap<string, TypeProperty>, mapped: ReadonlyMap<string, ReadonlySet<string>>, variants: readonly TypeVariant[], requiredProperties: readonly string[]): string[] {
  const names: Set<string> = new Set<string>(requiredProperties);
  for (const [propertyName, variantNames] of mapped) {
    if (variantNames.size === variants.length) names.add(propertyName);
  }
  for (const property of properties.values()) {
    if (property.optionality === "required" && variants.every((variant: TypeVariant): boolean => variant.properties.has(property.name))) names.add(property.name);
  }
  return Array.from(names).sort();
}

function constructorValidationEvidence(declaration: ts.Declaration, properties: ReadonlyMap<string, TypeProperty>, optionalProperties: ReadonlySet<string>, checker: ts.TypeChecker): SupersetEvidence | undefined {
  if (!ts.isClassDeclaration(declaration)) return;
  const constructor: ts.ConstructorDeclaration | undefined = declaration.members.find(ts.isConstructorDeclaration);
  if (!isPresent(constructor) || !isPresent(constructor.body)) return;
  const parameterProperties: Map<string, TypeProperty> = constructorParameterProperties(constructor, properties);
  const discriminators: readonly TypeProperty[] = Array.from(parameterProperties.values()).filter((item: TypeProperty): boolean => stringLiteralValues(item.type).length > 1);
  for (const discriminator of discriminators) {
    const variants: TypeVariant[] = constructorVariants(constructor, discriminator.name, optionalProperties);
    const evidence: SupersetEvidence | undefined = evidenceForValidationProperties(declaration, discriminator.name, variants, properties, "Constructor validation rejects missing and conflicting variant-specific fields.");
    if (isPresent(evidence)) return evidence;
  }
  return;
}

function constructorParameterProperties(constructor: ts.ConstructorDeclaration, properties: ReadonlyMap<string, TypeProperty>): Map<string, TypeProperty> {
  const parameterProperties: Map<string, TypeProperty> = new Map<string, TypeProperty>();
  for (const [name, property] of properties) {
    if (hasParameterPropertyNamed(constructor, name)) parameterProperties.set(name, property);
  }
  return parameterProperties;
}

function hasParameterPropertyNamed(constructor: ts.ConstructorDeclaration, name: string): boolean {
  for (const parameter of constructor.parameters) {
    if (isParameterProperty(parameter) && ts.isIdentifier(parameter.name) && parameter.name.text === name) return true;
  }
  return false;
}

function constructorVariants(constructor: ts.ConstructorDeclaration, discriminator: string, optionalProperties: ReadonlySet<string>): TypeVariant[] {
  const variants: TypeVariant[] = [];
  for (const statement of constructor.body?.statements ?? []) {
    if (!ts.isIfStatement(statement) || !containsThrow(statement.thenStatement)) continue;
    const discriminatorValue: string | undefined = equalityStringValue(statement.expression, discriminator);
    if (!isPresent(discriminatorValue)) continue;
    const required: Set<string> = new Set<string>();
    const prohibited: Set<string> = new Set<string>();
    collectParameterPresenceChecks(statement.expression, optionalProperties, required, prohibited);
    if (required.size === 0 || prohibited.size === 0) continue;
    variants.push({
      name: `${discriminatorValue} variant`,
      discriminator,
      value: discriminatorValue,
      properties: required
    });
    const current: TypeVariant = variants.at(-1)!;
    (current as { properties: ReadonlySet<string> }).properties = new Set<string>([...current.properties, ...Array.from(prohibited, (property: string): string => `!${property}`)]);
  }
  return variants;
}

function collectParameterPresenceChecks(node: ts.Node, optionalProperties: ReadonlySet<string>, required: Set<string>, prohibited: Set<string>): void {
  if (ts.isBinaryExpression(node)) {
    const leftProperty: string | undefined = identifierText(node.left);
    const rightProperty: string | undefined = identifierText(node.right);
    const property: string | undefined = leftProperty ?? rightProperty;
    const other: ts.Expression = isPresent(leftProperty) ? node.right : node.left;
    if (isPresent(property) && optionalProperties.has(property) && isUndefinedExpression(other)) {
      if (node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken) required.add(property);
      else if (node.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken) prohibited.add(property);
    }
  }
  node.forEachChild((child: ts.Node) => collectParameterPresenceChecks(child, optionalProperties, required, prohibited));
}

function identifierText(node: ts.Expression): string | undefined {
  if (ts.isIdentifier(node)) return node.text;
  return;
}

function equalityStringValue(node: ts.Node, identifierName: string): string | undefined {
  if (ts.isBinaryExpression(node)) {
    const isEquality: boolean = node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken;
    if (isEquality && ts.isIdentifier(node.left) && node.left.text === identifierName && ts.isStringLiteral(node.right)) return node.right.text;
    if (isEquality && ts.isIdentifier(node.right) && node.right.text === identifierName && ts.isStringLiteral(node.left)) return node.left.text;
  }
  let result: string | undefined;
  node.forEachChild((child: ts.Node) => {
    if (!isPresent(result)) result = equalityStringValue(child, identifierName);
  });
  return result;
}

function containsThrow(node: ts.Node): boolean {
  if (ts.isThrowStatement(node)) return true;
  let found: boolean = false;
  node.forEachChild((child: ts.Node) => {
    if (!found && !ts.isFunctionLike(child)) found = containsThrow(child);
  });
  return found;
}

function reportSuperset(diagnostics: GateDiagnostic[], evidence: SupersetEvidence): void {
  const sourceFile: ts.SourceFile = evidence.declaration.getSourceFile();
  const variants: string = evidence.variants.map(formatVariant).join("; ");
  const intermediateBases: string = formatIntermediateBases(evidence);
  const variantProperties: string = formatVariantProperties(evidence);
  const shared: string = evidence.sharedProperties.join(", ") || "none identified";
  const rootBase: string = `Recommended root base: ${evidence.name}<T extends string> with ${shared} as shared properties.`;
  const union: string = `Recommended discriminated union: ${formatRecommendedUnion(evidence)}.`;
  const details: string = `Superset type ${evidence.name}; discriminator ${evidence.discriminator}. Evidence: ${evidence.evidence} Variants: ${variants}. ${rootBase} ${intermediateBases} Variant-specific properties: ${variantProperties}. ${union}`;
  report(diagnostics, sourceFile, declarationNameNode(evidence.declaration), GATE_CODES.security.supersetType, `${details} ${BUILD_GATE_MESSAGES.nullishSupersetType}`);
}

function declarationNameNode(declaration: ts.Declaration): ts.Node {
  if (ts.isInterfaceDeclaration(declaration) || ts.isClassDeclaration(declaration) || ts.isTypeAliasDeclaration(declaration)) return declaration.name ?? declaration;
  return declaration;
}

function formatVariant(variant: TypeVariant): string {
  return `${variant.name} (${variant.discriminator}="${variant.value}")`;
}

function formatIntermediateBases(evidence: SupersetEvidence): string {
  const groups: Map<string, string[]> = new Map<string, string[]>();
  for (const [property, variants] of evidence.properties) {
    if (variants.size < 2 || variants.size >= evidence.variants.length) continue;
    const variantNames: string = Array.from(variants).sort().join(", ");
    const properties: string[] = groups.get(variantNames) ?? [];
    properties.push(property);
    groups.set(variantNames, properties);
  }
  if (groups.size === 0) return "No intermediate base identified.";
  const recommendations: string[] = [];
  for (const [variantNames, properties] of groups) {
    const property: string = properties[0]!;
    const baseName: string = `${capitalize(property.split(/(?=[A-Z])|[_-]/u)[0]!)}${evidence.name}`;
    recommendations.push(`${baseName} for ${properties.join(", ")} shared by ${variantNames}`);
  }
  return `Recommended intermediate bases: ${recommendations.join("; ")}.`;
}

function capitalize(value: string): string {
  return value.length === 0 ? value : value[0]!.toUpperCase() + value.slice(1);
}

function formatVariantProperties(evidence: SupersetEvidence): string {
  const parts: string[] = [];
  for (const variant of evidence.variants) {
    const properties: string[] = Array.from(evidence.properties.entries()).filter(([, variants]: [string, ReadonlySet<string>]): boolean =>
      variants.size === 1 && variants.has(variant.name)).map(([name]: [string, ReadonlySet<string>]): string => name);
    if (properties.length > 0) parts.push(`${variant.name}: ${properties.join(", ")}`);
  }
  return parts.join("; ") || "none identified";
}

function formatRecommendedUnion(evidence: SupersetEvidence): string {
  const variants: string[] = evidence.variants.map((variant: TypeVariant): string => {
    if (variant.name !== variant.value && !variant.name.endsWith(" variant")) return variant.name;
    return `${evidence.name}${capitalize(variant.value)}`;
  });
  return variants.join(" | ");
}

