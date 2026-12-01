#!/usr/bin/env node
import path from "node:path";
import ts from "typescript";
import { analyzeCompilerOptions, analyzeProgram, analyzeTestDirectories } from "./analyzer.js";
import { defaultPolicy, parseManifest } from "./policy.js";

interface Arguments {
  readonly projectPath: string;
  readonly policyPath?: string;
}

function parseArguments(args: readonly string[]): Arguments {
  let projectPath = "tsconfig.json";
  let policyPath: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] === "--project" && args[index + 1] !== undefined) projectPath = args[++index];
    else if (args[index] === "--config" && args[index + 1] !== undefined) policyPath = args[++index];
    else throw new Error("Unknown or incomplete argument '" + args[index] + "'. Use --project <tsconfig> and optional --config <active-buildgates.json>.");
  }
  return { projectPath, ...(policyPath === undefined ? {} : { policyPath }) };
}

function main(): void {
  const args = parseArguments(process.argv.slice(2));
  const projectPath = path.resolve(args.projectPath);
  const policyPath = args.policyPath === undefined ? projectPath : path.resolve(args.policyPath);
  const parsedConfig = parseProjectConfig(projectPath);
  if (parsedConfig === undefined) throw new Error("Unable to read TypeScript project '" + projectPath + "'.");
  const policy = args.policyPath === undefined ? defaultPolicy : parseManifest(policyPath);
  const diagnostics = [...analyzeProjectGraph(projectPath, policy), ...analyzeTestDirectories(path.dirname(policyPath), policy)];
  for (const diagnostic of diagnostics) console.error(diagnostic.fileName + ":" + diagnostic.line + ":" + diagnostic.column + " " + diagnostic.code + " " + diagnostic.message);
  if (diagnostics.length > 0) process.exitCode = 1;
}

function analyzeProjectGraph(projectPath: string, policy: typeof defaultPolicy): ReturnType<typeof analyzeProgram>[number][] {
  const visited = new Set<string>();
  const diagnostics: ReturnType<typeof analyzeProgram>[number][] = [];
  const visit = (configPath: string): void => {
    const resolved = path.resolve(configPath);
    if (visited.has(resolved)) return;
    visited.add(resolved);
    const parsed = parseProjectConfig(resolved);
    if (parsed === undefined) throw new Error("Unable to read TypeScript project '" + resolved + "'.");
    diagnostics.push(...analyzeCompilerOptions(resolved, parsed.options, policy));
    const program = ts.createProgram({ rootNames: parsed.fileNames, options: parsed.options, ...(parsed.projectReferences === undefined ? {} : { projectReferences: parsed.projectReferences }) });
    diagnostics.push(...analyzeProgram(program, policy));
    for (const reference of parsed.projectReferences ?? []) {
      const candidate = path.resolve(path.dirname(resolved), reference.path);
      visit(ts.sys.directoryExists(candidate) ? path.join(candidate, "tsconfig.json") : candidate);
    }
  };
  visit(projectPath);
  return diagnostics;
}

function parseProjectConfig(configPath: string): ts.ParsedCommandLine | undefined {
  const host: ts.ParseConfigFileHost = {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic(diagnostic: ts.Diagnostic): void {
      throw new Error(configPath + ": " + ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n"));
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
