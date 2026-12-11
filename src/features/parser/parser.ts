import { invoke } from "@tauri-apps/api/core";


export interface ParserInfo {
  id: string;
  name: string;
  description: string;
  distribution?: string;
  version?: string;
}


export interface ParsersResult {
  success: boolean;
  parsers: ParserInfo[];
  error?: string;
}

// Conceptually:
//    {
//    "/data/experiment/xrd": {
//        type: "parser",
//        parserId: "openbis_parser_example_entry_point",
//    },
//
//    "/data/experiment/xrd/README.txt": {
//        type: "ignore",
//    },
//    }
export type ParserAssignment =
  | {
      type: "parser";
      parserId: string;
    }
  | {
      type: "ignore";
    };


export type ParserAssignments =
  Record<string, ParserAssignment>;


let parsersRequest:
  Promise<ParsersResult> | null =
    null;

export async function getParsers(): Promise<ParsersResult> {
  if (!parsersRequest) {
    parsersRequest =
      invoke<ParsersResult>(
        "get_parsers",
      ).then(
        (result) => {
          if (!result.success) {
            parsersRequest = null;
          }

          return result;
        },
        (error) => {
          parsersRequest = null;
          throw error;
        },
      );
  }

  return parsersRequest;
}