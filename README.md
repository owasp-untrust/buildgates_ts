# BuildGates for TypeScript

`@untrust/buildgates` is a TypeScript compiler-API command that makes policy violations fail a normal npm build. Each diagnostic ID names its category; numbers are sequential within that category.

## Diagnostic categories

### API bans — `UBGAPI####`

- `UBGAPI0001`: configured unsafe calls are rejected with replacement guidance.
- `UBGAPI0002`: configured imports are rejected before duplicate call findings.

### Security and safe data — `UBGSEC####`

- `UBGSEC0001`: null and undefined require a directly preceding reviewed justification.
- `UBGSEC0002`: mutable class state must use native `#private` fields; computed fields are rejected, and the optional member prefix is enforced.
- `UBGSEC0003`: dynamic ordinary-object property access and checks are rejected; use `Map`.
- `UBGSEC0004`: object spread, `for...in`, dynamic object keys, and direct prototype access are rejected.
- `UBGSEC0005`: `Record` is rejected; use `Map` for dynamic keys.

### Clean code — `UBGCC####`

- `UBGCC0001`: `var` is forbidden; local `const` and `let` declarations need explicit types; variable-bound arrows and callbacks with a non-void contextual return type require an explicit return annotation. Void-returning callbacks are exempt.
- `UBGCC0002`: `tryXxx`/`TryXxx` methods must return `neverthrow` `Result` or `ResultAsync`.
- `UBGCC0003`: interface, object, and object-type members follow the configured one-member-per-line and indentation rules.
- `UBGCC0004`: qualified `typeof` type queries use a named type alias.
- `UBGCC0005`: `ReturnType` in `defineTypes` clauses uses a named alias.
- `UBGCC0006`: `defineTypes` fields use named type and runtime aliases.
- `UBGCC0007`: bare `flag`/`Flag` names are rejected as non-descriptive.
- `UBGCC0008`: boolean fields use a named-state type or a reviewed legacy exception.
- `UBGCC0009`–`UBGCC0014`: test metadata, test file placement, test-only types, type alias suffixes, TypeScript-only sources, and test-directory layout.
- `UBGCC0015`–`UBGCC0016`: variable annotations use `string` or a named type instead of inline string literals or literal unions.
- `UBGCC0017`: imports are static and top-level.
- `UBGCC0018`: local arrow functions longer than the configured line limit are extracted to module-level functions. Direct callbacks passed to `test()` are exempt. Callbacks passed directly to methods named `on` or `on` followed by an uppercase letter, plus timer callbacks passed to `setTimeout`, `setInterval`, or `setImmediate`, use the same separate, larger configurable line limit; names such as `one`, `onto`, and `onion` do not qualify. Retaining a longer local arrow is strongly discouraged. Only use the escape hatch if there is no way to extract the code to a module-level function. If an exception is necessary, its comment must follow the escape-hatch comment requirements: immediately precede the arrow, list exactly the captured local variables, and give a specific reason why extraction to a module-level or class-level function taking those variables as parameters is unsuitable. Use `// UNTRUST-ALLOW-LOCAL-ARROW: [capturedName, otherCapture] Why extraction to a module-level or class-level function taking these variables as parameters is unsuitable: <specific reason of at least 120 characters>`. The gate resolves captured local variables and requires the listed names to match exactly, with no missing or unused names. “It is clearer here” is not a sufficient reason.
- `UBGCC0019`: chained or nested ternary expressions are forbidden; split the decision into named intermediate variables or `if`/`else` branches.
- `UBGCC0020`: a fully annotated variable-bound arrow function must not repeat its function type on the variable.
- `UBGCC0021` and `UBGCC0022`: named object types with fields should use interfaces; long anonymous object shapes should use a specific named interface.
- `UBGCC0023`: test assertions accept constants, variables, and zero-argument method calls; assign computed results to a meaningful local `const` first.

### Logging and reliability — `UBGLOG####`

- `UBGLOG0001`: catch handlers log the caught error first.
- `UBGLOG0002`: throws use `logAndThrow`, or have a reviewed explanation for why they are not logged at that point.
- `UBGLOG0003`: HTTP requests use the logged fetch wrapper.

### Compiler and configuration — `UBGCFG####`

- `UBGCFG0001`: `strictNullChecks` must be enabled when required by policy.
- `UBGCFG0002`: `exactOptionalPropertyTypes` must be enabled when required by policy.
- `UBGCFG0003`: a manifest or category configuration is malformed or incomplete.

## Configuration

Pass an `active-buildgates.json` manifest to `--config`. It must reference one distinct JSON file for each category, relative to the manifest:

~~~json
{
  "apiBans": "api-bans.json",
  "security": "security.json",
  "cleanCode": "clean-code.json",
  "logging": "logging.json",
  "compiler": "compiler.json"
}
~~~

The `*.example.json` files in this package provide a complete starter set. Boolean rule switches default to enabled when omitted and emit a `UBGCFG0004` warning naming the missing flag. Set a flag to `false` explicitly to disable that rule. Missing non-Boolean settings, malformed values, and unknown fields still fail configuration with `UBGCFG0003`. The clean-code configuration also sets `maxLocalArrowLines` (default `4`) and `maxEventListenerArrowLines` (default `7`, shared by event listener and timer callbacks).

- `api-bans.json` controls forbidden calls and imports. The built-in prototype-pollution and object-merging call bans remain active; project entries add additional bans.
- `security.json` controls nullish justifications, member-state policy, object-key and object-composition rules, and `Record`. It also sets the justification marker/length and optional member prefix. All Boolean gates, including `detectSupersetTypes`, default to `true` with a warning when omitted.
- `clean-code.json` contains an on/off switch for each clean-code diagnostic, including `requireSimpleTestAssertionValues` for `UBGCC0023`. `testAssertionFunctions` lists assertion call-name patterns; `*` matches any sequence, and defaults to `expect`, `assert.*`, `assert`, and `assert*`. `UBGCC0021` prefers interfaces over named fixed-field object aliases; `UBGCC0022` allows anonymous inline object types only when their compact form is at most 60 characters, otherwise requiring a specific named interface.
- `logging.json` contains an on/off switch for each logging rule.
- `compiler.json` controls whether `strictNullChecks` and `exactOptionalPropertyTypes` are required.

JSON values are validated. Invalid JSON, duplicate category file paths, missing categories, unknown fields, and invalid field types fail with `UBGCFG0003` rather than silently falling back. Without `--config`, all gates use the package defaults, with checks enabled and compiler-option requirements disabled.

## Usage

~~~json
{
  "scripts": {
    "check:gates": "npm run compile && node dist/cli.js --project tsconfig.json --config active-buildgates.json",
    "compile": "tsc -p tsconfig.json",
    "build": "npm run check:gates && npm run compile"
  }
}
~~~

BuildGates compiles its own CLI first, then runs the CLI against the source project. The normal build compiles again after the gate passes, so syntax and type errors are reported before source-rule diagnostics and the emitted package reflects the checked source. The checker evaluates the root TypeScript project and its project-reference graph. Compiler option requirements are checked on each referenced project as well.

`UBGSEC0001` has one narrow escape hatch:

~~~ts
// UNTRUST-ALLOW-NULLISH: This legacy wire adapter immediately transforms the missing value into a validated explicit domain variant before application logic receives it.
return undefined;
~~~

The explanation must immediately precede the value and meet the configured minimum length. Other exceptions are documented beside their category rule above and in the relevant configuration example.
