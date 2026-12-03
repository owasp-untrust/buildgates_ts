export { analyzeCompilerOptions } from "./analyzers/compiler.js";
export { analyzeTestDirectories } from "./analyzers/clean-code.js";
export { type GateDiagnostic } from "./diagnostic-codes.js";
import ts from "typescript";
import type { BuildGatesPolicy } from "./policy.js";
import { type GateDiagnostic } from "./diagnostic-codes.js";
import type { TestOnlyTypeReference } from "./analyzers/clean-code.js";
import type { ImportBinding } from "./analyzers/shared.js";
import { analyzeCall, collectImportBindings } from "./analyzers/api-bans.js";
import { analyzeRecordType, analyzeNullish, analyzeMemberState, analyzeDynamicObjectAccess, analyzeObjectComposition } from "./analyzers/security.js";
import { analyzeSupersetTypes } from "./analyzers/superset-types.js";
import { analyzeFetch, analyzeLogging } from "./analyzers/logging.js";
import { analyzeTypeScriptSource, analyzeTypeAliasSuffix, analyzeObjectTypeAliases, analyzeInlineObjectTypes, analyzeTestAssertionValues, collectTestOnlyTypeReferences, analyzeTestOnlyTypeReferences, analyzeTestFileLocation, analyzeTestCaseModule, analyzeDefineTypesField, analyzeBareFlag, analyzeBooleanField, analyzeDefineTypesReturnType, analyzeQualifiedTypeof, analyzeMemberLines, analyzeVariableDeclaration, analyzeInlineImport, analyzeArrowFunction, analyzeLocalArrowFunction, analyzeTryMethod, analyzeChainedTernary } from "./analyzers/clean-code.js";
import { compareDiagnostics, visit } from "./analyzers/shared.js";

export function analyzeProgram(program: ts.Program, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  const checker: ts.TypeChecker = program.getTypeChecker();
  const diagnostics: GateDiagnostic[] = [];
  diagnostics.push(...analyzeSupersetTypes(program, policy));
  const testOnlyTypeReferences: readonly TestOnlyTypeReference[] = collectTestOnlyTypeReferences(program, checker, policy);
  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile || sourceFile.fileName.includes("/node_modules/") || sourceFile.fileName.includes("\\node_modules\\")) continue;
    const bindings: Map<ts.Symbol, ImportBinding> = collectImportBindings(sourceFile, checker, policy, diagnostics);
    analyzeTypeScriptSource(sourceFile, policy, diagnostics);
    analyzeTestFileLocation(sourceFile, policy, diagnostics);
    analyzeTestOnlyTypeReferences(sourceFile, testOnlyTypeReferences, policy, diagnostics);
    analyzeTypeAliasSuffix(sourceFile, policy, diagnostics);
    analyzeObjectTypeAliases(sourceFile, policy, diagnostics);
    analyzeInlineObjectTypes(sourceFile, policy, diagnostics);
    analyzeTestCaseModule(sourceFile, policy, diagnostics);
    visit(sourceFile, (node: ts.Node): void => analyzeSourceNode(sourceFile, node, checker, bindings, policy, diagnostics));
  }
  return diagnostics.sort(compareDiagnostics);
}

function analyzeSourceNode(sourceFile: ts.SourceFile, node: ts.Node, checker: ts.TypeChecker, bindings: Map<ts.Symbol, ImportBinding>, policy: BuildGatesPolicy, diagnostics: GateDiagnostic[]): void {
  analyzeTestAssertionValues(sourceFile, node, checker, policy, diagnostics);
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
  analyzeArrowFunction(sourceFile, node, checker, policy, diagnostics);
  analyzeLocalArrowFunction(sourceFile, node, checker, policy, diagnostics);
  analyzeChainedTernary(sourceFile, node, policy, diagnostics);
  analyzeLogging(sourceFile, node, policy, diagnostics);
  analyzeFetch(sourceFile, node, checker, policy, diagnostics);
  analyzeTryMethod(sourceFile, node, checker, bindings, policy, diagnostics);
  analyzeDynamicObjectAccess(sourceFile, node, checker, policy, diagnostics);
  analyzeObjectComposition(sourceFile, node, checker, policy, diagnostics);
  analyzeCall(sourceFile, node, checker, bindings, policy, diagnostics);
  analyzeRecordType(sourceFile, node, policy, diagnostics);
}
