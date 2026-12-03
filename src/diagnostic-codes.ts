interface SecurityGateCodes {
  readonly nullishJustification: "UBGSEC0001";
  readonly memberState: "UBGSEC0002";
  readonly dynamicObjectAccess: "UBGSEC0003";
  readonly objectComposition: "UBGSEC0004";
  readonly recordType: "UBGSEC0005";
  readonly supersetType: "UBGSEC0006";
}

interface ApiGateCodes {
  readonly forbiddenCall: "UBGAPI0001";
  readonly forbiddenImport: "UBGAPI0002";
}

interface CleanCodeGateCodes {
  readonly explicitLocalTypes: "UBGCC0001";
  readonly tryMethodResult: "UBGCC0002";
  readonly memberFormatting: "UBGCC0003";
  readonly qualifiedTypeofAlias: "UBGCC0004";
  readonly defineTypesReturnTypeAlias: "UBGCC0005";
  readonly defineTypesFieldAlias: "UBGCC0006";
  readonly descriptiveNames: "UBGCC0007";
  readonly booleanFields: "UBGCC0008";
  readonly testCaseModules: "UBGCC0009";
  readonly testFileLocation: "UBGCC0010";
  readonly testOnlyTypes: "UBGCC0011";
  readonly typeAliasSuffix: "UBGCC0012";
  readonly typescriptSources: "UBGCC0013";
  readonly testDirectoryLayout: "UBGCC0014";
  readonly stringLiteralVariableType: "UBGCC0015";
  readonly inlineLiteralUnionVariableType: "UBGCC0016";
  readonly topLevelImports: "UBGCC0017";
  readonly moduleLevelFunctions: "UBGCC0018";
  readonly chainedTernary: "UBGCC0019";
  readonly duplicateArrowType: "UBGCC0020";
  readonly objectTypeAlias: "UBGCC0021";
  readonly inlineObjectType: "UBGCC0022";
  readonly simpleTestAssertion: "UBGCC0023";
}

interface LoggingGateCodes {
  readonly catchFirst: "UBGLOG0001";
  readonly loggedThrows: "UBGLOG0002";
  readonly loggedFetch: "UBGLOG0003";
}

interface CompilerGateCodes {
  readonly strictNullChecks: "UBGCFG0001";
  readonly exactOptionalPropertyTypes: "UBGCFG0002";
  readonly invalidConfiguration: "UBGCFG0003";
}

interface GateCodes {
  readonly security: SecurityGateCodes;
  readonly api: ApiGateCodes;
  readonly cleanCode: CleanCodeGateCodes;
  readonly logging: LoggingGateCodes;
  readonly compiler: CompilerGateCodes;
}

export const GATE_CODES: GateCodes = {
  security: {
    nullishJustification: "UBGSEC0001",
    memberState: "UBGSEC0002",
    dynamicObjectAccess: "UBGSEC0003",
    objectComposition: "UBGSEC0004",
    recordType: "UBGSEC0005",
    supersetType: "UBGSEC0006"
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
    objectTypeAlias: "UBGCC0021",
    inlineObjectType: "UBGCC0022",
    simpleTestAssertion: "UBGCC0023"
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
};

type ValuesT<T> = T[keyof T];
export type GateCodeT = ValuesT<GateCodes["security"]> | ValuesT<GateCodes["api"]> | ValuesT<GateCodes["cleanCode"]> | ValuesT<GateCodes["logging"]> | ValuesT<GateCodes["compiler"]>;

export interface GateDiagnostic {
  readonly code: GateCodeT;
  readonly fileName: string;
  readonly line: number;
  readonly column: number;
  readonly message: string;
}
