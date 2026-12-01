# BuildGates for TypeScript

@untrust/buildgates is a compiler-API command that makes policy violations fail a normal npm build.

## Gates

- UBG001: null and undefined require a directly preceding reviewed justification.
- UBG002: mutable class state must use native #private fields; public mutable fields and computed class fields are rejected.
- UBG003: configured unsafe APIs are rejected with their replacement guidance.
- UBG004: configured imports are rejected before call analysis.
- UBG005: dynamic ordinary-object property reads, writes, checks, and deletes are rejected; use Map.
- UBG006: object spread, for...in, direct prototype access, and known object mergers are rejected.
- UBG008: configured compiler options must be enabled in every project reachable
  from the checked project-reference graph.
- UBG014: `var` is forbidden, local `const`/`let` declarations require an
  explicit type annotation, and arrow functions must omit return annotations.
- UBG016: `tryXxx`/`TryXxx` methods must explicitly return a chainable
  `neverthrow` result.
- UBG017: interface, object literal, and object type literal members must each be on a separate line.
- UBG018: qualified `typeof` type queries must be introduced by a type alias instead of repeated inline.
- UBG019: `ReturnType` inside `defineTypes` type arguments must be replaced by a named type alias.
- UBG020: fields in `defineTypes` type arguments must use named types, not inline object types.
- UBG021: bare `flag` / `Flag` identifiers and property names are forbidden.
- UBG022: boolean fields require a named-state type or a reviewed legacy-boundary exception.
- UBG023: test cases live in one-case modules and include prompt provenance metadata.
- UBG024: test files must be beneath a `test` or `tests` directory.
- UBG025: types used only by tests must be defined under the test directory.
- UBG026: the `T` suffix is reserved for type aliases.
- UBG027: JavaScript source files must be converted to TypeScript.
- UBG028: test directories must be siblings of their owning `src` directory.
- UBG029 (logging): a catch block must start by logging its caught error.
- UBG030 (logging): throw through `logAndThrow`, or document why the throw is not logged at that point.
- UBG031 (logging): HTTP fetch requests must use the logged fetch wrapper.
- UBG032: `Record` types are forbidden; use `Map` for dynamic keys.
- UBG033: variable declarations must not use string-literal type annotations.
- UBG034: variable declarations must not enumerate literal-union values inline.
- UBG035: imports must be static and declared at the top level of a file.
- UBG036: local arrow functions longer than two lines must be extracted to module-level function declarations unless they need lexical `this`.

Array, tuple, string, and typed-array indexing remain valid. Map access uses its explicit methods, never brackets.

For UBG029, the first statement of a catch must call `log`, `warn`, `error`, `logError`, or `logWarning` with the caught value. UBG030 permits a directly preceding `// UNTRUST-ALLOW-UNLOGGED-THROW: <reason>` comment meeting the configured minimum length. Use this only where the error has already been logged or a documented reason prevents logging. `logAndThrow` logs and throws the same error; its own throw needs this exception.

## Clean-code configuration

Clean-code rules are enabled by default. An optional `cleanCode.json` next to the root project `tsconfig.json` controls them for the entire referenced project graph:

~~~json
{
  "interfaceFieldPerLine": true,
  "requireQualifiedTypeofAlias": true,
  "requireDefineTypesReturnTypeAlias": true,
  "requireDefineTypesFieldAlias": true,
  "disallowBareFlagName": true,
  "disallowBooleanFields": true,
  "requireTestCaseModules": true,
  "requireTestsUnderTestDirectory": true,
  "requireTestOnlyTypesInsideTests": true,
  "requireTypeAliasSuffixT": true,
  "requireTypeScriptSources": true,
  "requireTestDirectoriesAdjacentToSource": true,
  "disallowStringLiteralVariableTypes": true,
  "disallowInlineLiteralUnionVariableTypes": true,
  "requireTopLevelImports": true,
  "requireModuleLevelFunctions": true
}
~~~

UBG036 rejects a local arrow function whose source spans more than two lines when it does not use lexical `this`. Move the implementation to a named module-level function and pass its dependencies as parameters. This extraction is the expected outcome: retaining a long local arrow is strongly discouraged. Only a genuinely compelling reason should justify keeping one in place. In that rare case, put an immediately preceding `// UNTRUST-ALLOW-LOCAL-ARROW: <reason>` comment on the declaration (or callback) with at least the configured `minimumJustificationCharacters` (120 by default). The explanation must state why extraction would be harmful or break required behavior; convenience or nearby placement is not sufficient. Set `requireModuleLevelFunctions` to `false` only when a project deliberately chooses not to enforce this rule.

Set `interfaceFieldPerLine` to `false` to disable the rule for interfaces and both object literal forms. A present non-boolean value is an error. The check covers properties, methods, call, construct and index signatures, shorthand properties and spreads. Object literals and object type literals that fit within 60 characters, excluding leading indentation, must be on one line; longer objects put each member on its own line. For a union object type, the union branch marker counts as one indentation level, so fields are indented four spaces beyond the branch line's leading indentation. This permits the usual multiline form for longer discriminated-union variants while requiring short variants to stay inline. Nested objects are checked independently. Multiline objects with comments or template literals are not forced onto one line. A member may itself span multiple lines, but another member cannot start on its final line. Arrays and destructuring patterns are unaffected. The configuration name is retained for compatibility.

UBG018 requires a direct alias such as `type ClassNameT = typeof CLASS_NAME.ClassName`, then uses of `ClassNameT` instead of the qualified query in annotations and generic arguments. It also applies inside other type aliases, so the `typeof` must be the alias's direct right-hand side. Runtime `typeof` and unqualified type queries such as `typeof value` are unaffected. Set `requireQualifiedTypeofAlias` to `false` to disable this check.

UBG019 rejects `ReturnType` inside `defineTypes` type arguments, including the arguments in `typeof defineTypes<...>`. Define the return type separately, such as `type PublicClassificationT = ReturnType<PublicClassificationFactoryT>`, and use that alias in the definition. Other uses of `ReturnType` remain allowed. Set `requireDefineTypesReturnTypeAlias` to `false` to disable this check.

UBG020 rejects inline object types for individual fields of `defineTypes` type arguments, including `typeof defineTypes<...>`; define a named type such as `type MethodT = { ... }` and use `defineTypes<{ Method: MethodT }>`. It also requires each field in a runtime definitions object to reference a named value, for example `defineTypes({ Method: methodDefinition })`, rather than contain an inline object or factory call. It checks directly supplied objects and locally declared definitions objects; dynamically produced or imported definitions cannot be inspected statically by this rule. Set `requireDefineTypesFieldAlias` to `false` to disable it.

UBG021 rejects the exact identifier or declared property name `flag`, case-insensitively, including `Flag`; use a descriptive name instead. Longer names such as `featureFlag` and ordinary string values are not affected. Set `disallowBareFlagName` to `false` to disable it.

UBG022 rejects boolean fields in class properties, interface and object type properties, and constructor parameter properties. It resolves aliases and optional boolean types, and catches inferred class fields. Prefer an enum or named-state union. Literal discriminants such as `kind: true` are not treated as variable boolean fields; function parameters, local variables, return types, and object literal values are outside the rule. Set `disallowBooleanFields` to `false` to disable it. For a legacy wire or library boundary that cannot change, place an immediately preceding `// UNTRUST-ALLOW-BOOLEAN: <reason>` comment with at least the configured `minimumJustificationCharacters` (120 by default) explaining the compatibility constraint.

UBG023 separates lifecycle suites from test cases. A `*.test.*` or `*.spec.*` file may own `before`/`after` setup and import registration functions, but must not declare `test(...)` or `it(...)` directly. Each `*.case.*` file must register exactly one test from an exported registration function and export this metadata:

~~~ts
export const TEST_CASE_METADATA = {
  title: "class heading contains only its name",
  prompt: { availability: "available", text: "Add a visual test that the class name area has no other artifacts." }
};

export function registerClassHeadingCase(context: VisualContext): void {
  test(TEST_CASE_METADATA.title, async () => {
    // assertions using context
  });
}
~~~

When no generating prompt is available, use `prompt: { availability: "unavailable", reason: "The test predates prompt provenance." }`. The explicit unavailable state is required; provenance must never be silently omitted. Set `requireTestCaseModules` to `false` to disable UBG023.

UBG024 requires every `*.test.*`, `*.spec.*`, and `*.case.*` file to have an ancestor directory named `test` or `tests`, and that directory must be a sibling of `src` (for example, `client/src` and `client/tests`). Both names are accepted for established projects; use the plural `tests` for new code. Set `requireTestsUnderTestDirectory` to `false` to disable it.

UBG025 prevents production source from accumulating test-only interfaces and type aliases. When every explicit type reference to a production-defined interface or type alias occurs below a sibling `test`/`tests` directory, the test reference fails; move that type into the test tree. Types also referenced by non-test source are shared and remain valid. Set `requireTestOnlyTypesInsideTests` to `false` to disable it.

The check considers declarations in the current TypeScript program's project source; it excludes declaration files and dependencies. Projects that consume emitted declarations should also include the original production source in a checked program when enforcing this rule across that boundary.

UBG026 requires every `type` alias to end in a trailing capital `T`, for example `type ClassNameT = { value: string }` or `type PublicClassificationT = ReturnType<PublicClassificationFactoryT>`. Interfaces, classes, and enums must use descriptive names without that suffix. Set `requireTypeAliasSuffixT` to `false` to disable it.

UBG027 rejects `.js` and `.mjs` source files included by the checked TypeScript project. To enforce it during a migration, include the JavaScript directory in a no-emit project with `allowJs: true`; the gate then reports each file until it is converted to `.ts` or `.tsx`. Set `requireTypeScriptSources` to `false` to disable it.

UBG028 scans the complete directory tree rooted at the directory containing `buildgates.json`, excluding generated and dependency directories. Every directory named `test` or `tests` must directly sit beside a `src` directory. For example, `server/tests` is valid only when `server/src` exists; a root-level `tests` directory beside only `server/src` and `client/src` is rejected. Set `requireTestDirectoriesAdjacentToSource` to `false` to disable it.

UBG033 rejects a single string literal in a variable annotation, for example `const host: "127.0.0.1" = "127.0.0.1"`. Use `string` when any string is valid, or a named closed-vocabulary type when it is not. Set `disallowStringLiteralVariableTypes` to `false` to disable it.

UBG034 rejects an inline union that consists entirely of string, numeric, or bigint literal values in a variable annotation, for example `let mode: "a" | "b" | "c" = "b"`. Define a named alias such as `type ModeT = "a" | "b" | "c"`, or use an enum, then annotate the variable with that name. Set `disallowInlineLiteralUnionVariableTypes` to `false` to disable it.

UBG035 rejects dynamic `import(...)` expressions, inline type imports such as `import("ws").Server`, and import declarations nested in a namespace or module. Use static `import` or `import type` declarations at the top of the file so dependencies remain visible to review and build tooling. Set `requireTopLevelImports` to `false` to disable it.

## Required compiler options

Consumers can require nullability semantics in `buildgates.json`:

~~~json
{
  "requireStrictNullChecks": true,
  "requireExactOptionalPropertyTypes": true
}
~~~

The command evaluates the root project and every referenced project, so a child
`tsconfig` cannot silently disable either option. `strict: true` satisfies the
strict-null-checks requirement unless the child explicitly disables it;
`exactOptionalPropertyTypes` must be explicitly true.

## Local declarations

Use `const` by default and state its type. `let` is allowed only for genuine
reassignment and also needs an explicit type; `var` is always rejected.

~~~ts
const limit: number = 20;
let attempts: number = 0;
~~~

Arrow functions infer their return types. State the function type where it is
owned (a variable annotation or callback parameter type), rather than on the
lambda itself:

~~~ts
const lengthOf: (value: string) => number = (value: string) => value.length;
~~~

## Try methods

TypeScript has no native `Result` type. Use [`neverthrow`](https://github.com/supermacro/neverthrow): synchronous `tryXxx` methods return `Result<T, E>` and asynchronous work returns `ResultAsync<T, E>`. Both support `map` and `andThen` composition. JavaScript has no by-reference parameter mechanism, so a boolean-plus-out-parameter convention is prohibited.

## Use

Install the package as a development dependency and add the gate before TypeScript emission:

~~~json
{
  "scripts": {
    "check:gates": "untrust-buildgates --project tsconfig.json --config buildgates.json",
    "build": "npm run check:gates && tsc -b"
  }
}
~~~

Copy buildgates.example.json to the consuming project as buildgates.json. The consuming project owns its policy additions and replacement messages.

UBG001 has one narrow escape hatch:

~~~ts
// UNTRUST-ALLOW-NULLISH: The external wire protocol represents a missing optional field with undefined; the boundary adapter immediately converts it to an explicit domain variant.
return undefined;
~~~

The explanation must be directly above the literal and meet the configured minimum length.

"# buildgates_ts" 
