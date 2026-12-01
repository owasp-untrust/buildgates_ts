import ts from "typescript";
import type { BuildGatesPolicy } from "../policy.js";
import { GATE_CODES, type GateDiagnostic } from "../diagnostic-codes.js";
import { configurationDiagnostic } from "./shared.js";

export function analyzeCompilerOptions(configPath: string, options: ts.CompilerOptions, policy: BuildGatesPolicy): readonly GateDiagnostic[] {
  const diagnostics: GateDiagnostic[] = [];
  const strictNullChecks = options.strictNullChecks === true || (options.strictNullChecks === undefined && options.strict === true);
  if (policy.requireStrictNullChecks && !strictNullChecks) {
    diagnostics.push({ ...configurationDiagnostic(configPath, "strictNullChecks must be enabled for this project."), code: GATE_CODES.compiler.strictNullChecks });
  }
  if (policy.requireExactOptionalPropertyTypes && options.exactOptionalPropertyTypes !== true) {
    diagnostics.push({ ...configurationDiagnostic(configPath, "exactOptionalPropertyTypes must be enabled for this project."), code: GATE_CODES.compiler.exactOptionalPropertyTypes });
  }
  return diagnostics;
}
