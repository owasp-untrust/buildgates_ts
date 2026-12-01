export const GATE_CODES = {
  security: {
    nullishJustification: "UBGSEC0001",
    memberState: "UBGSEC0002",
    dynamicObjectAccess: "UBGSEC0003",
    objectComposition: "UBGSEC0004",
    recordType: "UBGSEC0005"
  },
  api: {
    forbiddenCall: "UBGAPI0001",
    forbiddenImport: "UBGAPI0002"
  },
  cleanCode: {
    explicitLocalTypes: "UBGCC0001",
    tryMethodResult: "UBGCC0002",
    memberFormatting: "UBGCC0003",
    qualifiedTypeofAlias: "UBGCC0004",
    defineTypesReturnTypeAlias: "UBGCC0005",
    defineTypesFieldAlias: "UBGCC0006",
    descriptiveNames: "UBGCC0007",
    booleanFields: "UBGCC0008",
    testCaseModules: "UBGCC0009",
    testFileLocation: "UBGCC0010",
    testOnlyTypes: "UBGCC0011",
    typeAliasSuffix: "UBGCC0012",
    typescriptSources: "UBGCC0013",
    testDirectoryLayout: "UBGCC0014",
    stringLiteralVariableType: "UBGCC0015",
    inlineLiteralUnionVariableType: "UBGCC0016",
    topLevelImports: "UBGCC0017",
    moduleLevelFunctions: "UBGCC0018",
    chainedTernary: "UBGCC0019",
    duplicateArrowType: "UBGCC0020",
    objectTypeAlias: "UBGCC0021"
  },
  logging: {
    catchFirst: "UBGLOG0001",
    loggedThrows: "UBGLOG0002",
    loggedFetch: "UBGLOG0003"
  },
  compiler: {
    strictNullChecks: "UBGCFG0001",
    exactOptionalPropertyTypes: "UBGCFG0002",
    invalidConfiguration: "UBGCFG0003"
  }
} as const;

type ValuesT<T> = T[keyof T];
export type GateCodeT = ValuesT<typeof GATE_CODES.security> | ValuesT<typeof GATE_CODES.api> | ValuesT<typeof GATE_CODES.cleanCode> | ValuesT<typeof GATE_CODES.logging> | ValuesT<typeof GATE_CODES.compiler>;

export interface GateDiagnostic {
  readonly code: GateCodeT;
  readonly fileName: string;
  readonly line: number;
  readonly column: number;
  readonly message: string;
}
