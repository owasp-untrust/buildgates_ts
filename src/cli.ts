#!/usr/bin/env node
import path from "node:path";
import ts from "typescript";
import { analyzeCompilerOptions, analyzeProgram, analyzeTestDirectories } from "./analyzer.js";
import { defaultPolicy, parseManifest } from "./policy.js";
import type { BuildGatesPolicy } from "./policy.js";
import type { GateDiagnostic } from "./diagnostic-codes.js";
import { logAndThrow } from "./analyzers/shared.js";

interface Arguments {
  readonly projectPath: string;
  readonly policyPath?: string;
}

function parseArguments(args: readonly string[]): Arguments {
  let projectPath: string = "tsconfig.json";
  let policyPath: string | undefined;
  for (let index: number = 0; index < args.length; index += 1) {

    // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
    if (args[index] === "--project" && args[index + 1] !== undefined) projectPath = args[++index];

    // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
    else if (args[index] === "--config" && args[index + 1] !== undefined) policyPath = args[++index];
    else logAndThrow(new Error("Unknown or incomplete argument '" + args[index] + "'. Use --project <tsconfig> and optional --config <active-buildgates.json>."));
  }

  // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
  return {
    projectPath,
    // UNTRUST-ALLOW-NULLISH: TypeScript configuration parsing legitimately omits optional fields, and this check keeps absent compiler metadata from being treated as a configured value.
    ...(policyPath === undefined ? {} : { policyPath })
  };
}

function main(): void {
  const args: Arguments = parseArguments(process.argv.slice(2));
  const projectPath: string = path.resolve(args.projectPath);

  // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
  const policyPath: string = args.policyPath === undefined ? projectPath : path.resolve(args.policyPath);
  const parsedConfig: ts.ParsedCommandLine | undefined = parseProjectConfig(projectPath);

  // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
  if (parsedConfig === undefined) logAndThrow(new Error("Unable to read TypeScript project '" + projectPath + "'."));

  // UNTRUST-ALLOW-NULLISH: This parser checks untrusted configuration or command-line input so it can distinguish omitted values from valid values before accepting policy.
  const policy: BuildGatesPolicy = args.policyPath === undefined ? defaultPolicy : parseManifest(policyPath);
  const diagnostics: GateDiagnostic[] = [...analyzeProjectGraph(projectPath, policy), ...analyzeTestDirectories(path.dirname(policyPath), policy)];
  for (const diagnostic of diagnostics) console.error(diagnostic.fileName + ":" + diagnostic.line + ":" + diagnostic.column + " " + diagnostic.code + " " + diagnostic.message);
  if (diagnostics.length > 0) process.exitCode = 1;
}

function analyzeProjectGraph(projectPath: string, policy: typeof defaultPolicy): ReturnType<typeof analyzeProgram>[number][] {
  const visited: Set<string> = new Set<string>();
  const diagnostics: ReturnType<typeof analyzeProgram>[number][] = [];
  visitProjectConfiguration(projectPath, policy, visited, diagnostics);
  return diagnostics;
}

function visitProjectConfiguration(configPath: string, policy: typeof defaultPolicy, visited: Set<string>, diagnostics: ReturnType<typeof analyzeProgram>[number][]): void {
  const resolved: string = path.resolve(configPath);
  if (visited.has(resolved)) return;
  visited.add(resolved);
  const parsed: ts.ParsedCommandLine | undefined = parseProjectConfig(resolved);
  // UNTRUST-ALLOW-NULLISH: Project configuration parsing can fail or omit compiler metadata; report that absence before attempting to inspect the parsed options.
  if (parsed === undefined) logAndThrow(new Error("Unable to read TypeScript project '" + resolved + "'."));
  diagnostics.push(...analyzeCompilerOptions(resolved, parsed.options, policy));
  const program: ts.Program = ts.createProgram({
    rootNames: parsed.fileNames,
    options: parsed.options,
    projectReferences: parsed.projectReferences ?? []
  });
  diagnostics.push(...analyzeProgram(program, policy));
  for (const reference of parsed.projectReferences ?? []) {
    const candidate: string = path.resolve(path.dirname(resolved), reference.path);
    const referenceConfig: string = ts.sys.directoryExists(candidate) ? path.join(candidate, "tsconfig.json") : candidate;
    visitProjectConfiguration(referenceConfig, policy, visited, diagnostics);
  }
}

function parseProjectConfig(configPath: string): ts.ParsedCommandLine | undefined {
  const host: ts.ParseConfigFileHost = {
    getCurrentDirectory: ts.sys.getCurrentDirectory,
    useCaseSensitiveFileNames: ts.sys.useCaseSensitiveFileNames,
    readDirectory: ts.sys.readDirectory,
    fileExists: ts.sys.fileExists,
    readFile: ts.sys.readFile,
    onUnRecoverableConfigFileDiagnostic(diagnostic: ts.Diagnostic): void {
      logAndThrow(new Error(configPath + ": " + ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n")));
    }
  };
  return ts.getParsedCommandLineOfConfigFile(configPath, {}, host);
}

try {
  main();
} catch (error: unknown) {
  console.error("UBGCFG0003 " + (error instanceof Error ? error.message : String(error)));
  process.exitCode = 2;
}
