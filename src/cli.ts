#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { analyzeCompilerOptions, analyzeProgram, analyzeTestDirectories } from "./analyzer.js";
import { defaultPolicy, parseCleanCodePolicy, parsePolicy } from "./policy.js";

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
    else throw new Error("Unknown or incomplete argument '" + args[index] + "'. Use --project <tsconfig> and optional --config <buildgates.json>.");
  }
  return { projectPath, ...(policyPath === undefined ? {} : { policyPath }) };
}

function main(): void {
  const args = parseArguments(process.argv.slice(2));
  const projectPath = path.resolve(args.projectPath);
  const policyPath = args.policyPath === undefined ? projectPath : path.resolve(args.policyPath);
  const parsedConfig = ts.getParsedCommandLineOfConfigFile(projectPath, {}, ts.sys as unknown as ts.ParseConfigFileHost);
  if (parsedConfig === undefined) throw new Error("Unable to read TypeScript project '" + projectPath + "'.");
  const basePolicy = args.policyPath === undefined ? defaultPolicy : parsePolicy(fs.readFileSync(policyPath, "utf8"));
  const cleanCodePath = path.join(path.dirname(projectPath), "cleanCode.json");
  const policy = fs.existsSync(cleanCodePath) ? parseCleanCodePolicy(fs.readFileSync(cleanCodePath, "utf8"), basePolicy) : basePolicy;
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
    const parsed = ts.getParsedCommandLineOfConfigFile(resolved, {}, ts.sys as unknown as ts.ParseConfigFileHost);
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

try {
  main();
} catch (error: unknown) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 2;
}
