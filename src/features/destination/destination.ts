import { invoke } from "@tauri-apps/api/core";


export interface SpacesResult {
  success: boolean;
  spaces: string[];
  error?: string;
}


let spacesRequest:
  Promise<SpacesResult> | null =
    null;


export interface ProjectsResult {
  success: boolean;
  projects: string[];
  error?: string;
}


export interface CollectionOption {
  code: string;
  label: string;
}


export interface CollectionsResult {
  success: boolean;
  collections: CollectionOption[];
  error?: string;
}


export async function getSpaces(): Promise<SpacesResult> {
  if (!spacesRequest) {
    spacesRequest =
      invoke<SpacesResult>(
        "get_spaces",
      ).then(
        (result) => {
          if (!result.success) {
            spacesRequest = null;
          }

          return result;
        },
        (error) => {
          spacesRequest = null;
          throw error;
        },
      );
  }

  return spacesRequest;
}


export async function getProjects(
  space: string,
): Promise<ProjectsResult> {
  return invoke<ProjectsResult>(
    "get_projects",
    { space },
  );
}


export async function getCollections(
  space: string,
  project: string,
): Promise<CollectionsResult> {
  return invoke<CollectionsResult>(
    "get_collections",
    {
      space,
      project,
    },
  );
}