import { apiUrl } from "@/config/apiUrls";
import { axiosAuxiliary } from "@/config/axiosConfig";
import { apiPost } from "@/modules/api/apiWrapper";
import { ApiResponse } from "@/modules/api/types";
import {
  ListWorkspacesResponse,
  WorkspaceCostSummary,
  WorkspaceListItem,
  WorkspacePageRequest,
  WorkspacePageResponse,
  WorkspaceTagBinding,
  WorkspaceTagFilter,
} from "@/modules/workspaces/types";
import formatSshUrl from "@/modules/workspaces/utils/formatSshUrl";
import quoteRsql from "@/modules/workspaces/utils/quoteRsql";

async function listWorkspaces(organizationId: string): Promise<ApiResponse<ListWorkspacesResponse>> {
  const body = {
    query: `{
          organization(ids: ["${organizationId}"]) {
            edges {
              node {
                id
                name
                workspace(sort: "name") {
                  edges {
                    node {
                      id
                      name
                      description
                      source
                      branch
                      terraformVersion
                      iacType
                      lastJobStatus
                      lastJobDate
                      locked
                      policyComplianceStatus
                      driftStatus
                      driftAdd
                      driftChange
                      driftDestroy
                      driftJobId
                      driftDetectionEnabled
                      driftAutoPaused
                      currentMonthlyCost
                      costCurrency
                      costUpdatedAt
                      workspaceTag {
                        edges {
                          node {
                            id
                            tagId
                            value
                          }
                        }
                      }
                      project {
                        edges {
                          node {
                            id
                            name
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }`,
  };

  const tempData = await apiPost<unknown, any>("/graphql/api/v1", body, {
    dataWrapped: true,
    contentType: "application/json",
  });

  if (tempData.isError) {
    return {
      isError: tempData.isError,
      responseCode: tempData.responseCode,
      error: tempData.error,
      originResponseCode: tempData.originResponseCode,
      data: {
        organizationId: "",
        organizationName: "",
        workspaces: [],
      },
    };
  }
  const organization = tempData.data.organization.edges[0].node;
  const includes = tempData.data.organization.edges[0].node.workspace.edges;

  const workspaces = includes.map((element: any) => {
    const lastStatus = element.node.lastJobStatus;
    const lastJobDate = element.node.lastJobDate;
    const ws: WorkspaceListItem = {
      id: element.node.id,
      lastRun: lastJobDate,
      lastStatus,
      name: element.node.name,
      description: element.node.description,
      branch: element.node.branch,
      iacType: element.node.iacType,
      source: element.node.source,
      normalizedSource: formatSshUrl(element.node.source),
      terraformVersion: element.node.terraformVersion,
      locked: element.node.locked,
      policyComplianceStatus: element.node.policyComplianceStatus,
      driftStatus: element.node.driftStatus ?? null,
      driftAdd: element.node.driftAdd ?? null,
      driftChange: element.node.driftChange ?? null,
      driftDestroy: element.node.driftDestroy ?? null,
      driftJobId: element.node.driftJobId ?? null,
      driftDetectionEnabled: element.node.driftDetectionEnabled ?? false,
      driftAutoPaused: element.node.driftAutoPaused ?? false,
      currentMonthlyCost: element.node.currentMonthlyCost != null ? Number(element.node.currentMonthlyCost) : null,
      costCurrency: element.node.costCurrency ?? null,
      costUpdatedAt: element.node.costUpdatedAt ?? null,
      tags: toTagBindings(element.node?.workspaceTag?.edges),
      projectId: element.node?.project?.edges?.[0]?.node?.id,
      projectName: element.node?.project?.edges?.[0]?.node?.name,
    };
    return ws;
  });

  return {
    isError: tempData.isError,
    responseCode: tempData.responseCode,
    error: tempData.error,
    originResponseCode: tempData.originResponseCode,
    data: {
      organizationId: organization?.id,
      organizationName: organization?.name,
      workspaces,
    },
  };
}

const workspaceSortMap: Record<WorkspacePageRequest["sort"], string> = {
  name_asc: "name,id",
  name_desc: "-name,-id",
  lastRun_asc: "lastJobDate,id",
  lastRun_desc: "-lastJobDate,-id",
  // Server pagination uses the stored status order, without prioritizing active runs.
  status: "lastJobStatus,id",
  source_asc: "source,id",
  source_desc: "-source,-id",
  terraformVersion_asc: "terraformVersion,id",
  terraformVersion_desc: "-terraformVersion,-id",
  cost_desc: "-currentMonthlyCost,-id",
  cost_asc: "currentMonthlyCost,id",
};

function combineFilters(...filters: (string | undefined)[]): string | undefined {
  return filters.filter(Boolean).join(";") || undefined;
}

function toTagBindings(edges: any): WorkspaceTagBinding[] | undefined {
  return edges?.map(({ node }: any) => ({ tagId: node.tagId, value: node.value ?? null }));
}

/** One tag filter as RSQL. Elide puts both predicates on one join alias, so they match the same binding. */
function tagPairExpression({ tagId, value }: WorkspaceTagFilter): string {
  const key = `workspaceTag.tagId==${quoteRsql(tagId)}`;
  return value ? `${key};workspaceTag.value==${quoteRsql(value)}` : key;
}

type WorkspaceFilterOverrides = Pick<WorkspacePageRequest, "status" | "policyStatus" | "drift" | "driftStatus">;

function workspaceFilter(
  request: WorkspacePageRequest,
  overrides: WorkspaceFilterOverrides = {},
  tagExpression?: string
): string | undefined {
  const status = overrides.status ?? request.status;
  const policyStatus = overrides.policyStatus ?? request.policyStatus;
  const drift = overrides.drift ?? request.drift;
  const driftStatus = overrides.driftStatus ?? request.driftStatus;
  const search = request.search?.trim();
  return combineFilters(
    search ? `(name=ini=${quoteRsql(`*${search}*`)},description=ini=${quoteRsql(`*${search}*`)})` : undefined,
    tagExpression,
    request.projectId === "__unassigned__"
      ? "project.id=isnull=true"
      : request.projectId
        ? `project.id==${quoteRsql(request.projectId)}`
        : undefined,
    status && status !== "All"
      ? status === "NeverExecuted"
        ? "(lastJobStatus=isnull=true,lastJobStatus==NeverExecuted)"
        : status === "waitingApproval"
          ? // lastJobStatus is the status of whichever run changed last, so a run waiting for approval is
            // hidden by a newer pending or completed run. Look at the runs themselves too.
            `(lastJobStatus==${quoteRsql(status)},job.status==${quoteRsql(status)})`
          : `lastJobStatus==${quoteRsql(status)}`
      : undefined,
    policyStatus && policyStatus !== "All"
      ? policyStatus === "UNKNOWN"
        ? "(policyComplianceStatus=isnull=true,policyComplianceStatus==UNKNOWN)"
        : `policyComplianceStatus==${quoteRsql(policyStatus)}`
      : undefined,
    drift ? "driftStatus==drifted" : undefined,
    driftStatus && driftStatus !== "All"
      ? driftStatus === "drifted"
        ? "driftStatus=='drifted'"
        : driftStatus === "clean"
          ? "driftStatus=='clean'"
          : driftStatus === "enabled"
            ? "driftDetectionEnabled==true"
            : driftStatus === "auto_paused"
              ? "driftAutoPaused==true"
              : undefined
      : undefined,
    // PostgreSQL sorts NULLs first on DESC; exclude unpriced workspaces when sorting by cost
    request.sort === "cost_desc" || request.sort === "cost_asc" ? "currentMonthlyCost=isnull=false" : undefined
  );
}

const STATUS_COUNT_KEYS = [
  "waitingApproval",
  "failed",
  "pending",
  "queue",
  "running",
  "completed",
  "rejected",
  "NeverExecuted",
];
const POLICY_COUNT_KEYS = ["COMPLIANT", "NON_COMPLIANT", "EXEMPTED", "UNKNOWN"];
const DRIFT_COUNT_KEYS = ["drifted", "clean", "enabled", "auto_paused"];

// Workspace is annotated @Paginate(maxPageSize = 10000) on the API side; asking for more is rejected.
const TAG_MATCH_PAGE_SIZE = 10000;

// The resolved ids are sent back once in the page query and once per facet count, and SQL Server allows at
// most 2100 parameters per statement.
const MAX_TAG_MATCH_IDS = 1000;

// Nothing has a null id. Still asking the server for an empty page keeps the facet counts and the
// organization name in the response.
const MATCHES_NOTHING = "id=isnull=true";

// Page turns and polling repeat the same request. Kept short, since tags also change outside this page.
const TAG_MATCH_CACHE_MS = 15000;
const TAG_MATCH_CACHE = { key: "", expression: "", resolvedAt: 0 };

/** Forgets the resolved tag filter, so a change to a workspace's tags shows in the next list request. */
function clearTagFilterCache() {
  TAG_MATCH_CACHE.key = "";
}

const TOO_MANY_TAG_MATCHES: ApiResponse<never> = {
  isError: true,
  responseCode: 400,
  error: {
    status: "Too many matching workspaces",
    message: `These tag filters match more than ${MAX_TAG_MATCH_IDS} workspaces together. Add a filter to narrow them down.`,
  },
};

/**
 * The tag part of the workspace filter, or the response that stopped it.
 *
 * One tag filter is a plain RSQL predicate. Several are ANDed, which Elide cannot express in one RSQL
 * expression: predicates on the same to-many path share a join alias, so two key/value pairs would have to
 * match one binding row. Instead the ids each filter matches are fetched in one aliased query and
 * intersected into `id=in=(...)`, which keeps paging, sorting and the facet counts on the server. A failed
 * or truncated lookup fails the page rather than show a list that is quietly missing workspaces.
 */
async function tagFilterExpression(
  request: WorkspacePageRequest
): Promise<{ expression?: string; failed?: ApiResponse<unknown> }> {
  const filters = request.tagFilters ?? [];
  if (filters.length <= 1) return { expression: filters[0] && tagPairExpression(filters[0]) };

  const cacheKey = JSON.stringify([request.organizationId, filters]);
  if (TAG_MATCH_CACHE.key === cacheKey && Date.now() - TAG_MATCH_CACHE.resolvedAt < TAG_MATCH_CACHE_MS) {
    return { expression: TAG_MATCH_CACHE.expression };
  }

  const aliases = filters.map((_, index) => `p${index}`);
  const body = {
    query: `query WorkspaceTagMatches($organizationIds: [String], ${aliases
      .map((alias) => `$${alias}: String`)
      .join(", ")}) {
      organization(ids: $organizationIds) {
        edges {
          node {
            ${aliases
              .map(
                (alias) =>
                  `${alias}: workspace(first: "${TAG_MATCH_PAGE_SIZE}", filter: $${alias}) { edges { node { id } } pageInfo { totalRecords } }`
              )
              .join("\n            ")}
          }
        }
      }
    }`,
    variables: {
      organizationIds: [request.organizationId],
      ...Object.fromEntries(aliases.map((alias, index) => [alias, tagPairExpression(filters[index])])),
    },
  };

  const response = await apiPost<typeof body, any>("/graphql/api/v1", body, {
    dataWrapped: true,
    contentType: "application/json",
  });
  if (response.isError) return { failed: response };

  const organization = response.data?.organization?.edges?.[0]?.node;
  let intersection: string[] | undefined;
  for (const alias of aliases) {
    const page = organization?.[alias];
    const ids: string[] = page?.edges?.map(({ node }: any) => node.id) ?? [];
    if ((page?.pageInfo?.totalRecords ?? 0) > ids.length) return { failed: TOO_MANY_TAG_MATCHES };
    const matched = new Set(ids);
    intersection = intersection === undefined ? ids : intersection.filter((id) => matched.has(id));
  }
  const ids = intersection ?? [];
  if (ids.length > MAX_TAG_MATCH_IDS) return { failed: TOO_MANY_TAG_MATCHES };

  const expression = ids.length === 0 ? MATCHES_NOTHING : `id=in=(${ids.map(quoteRsql).join(",")})`;
  Object.assign(TAG_MATCH_CACHE, { key: cacheKey, expression, resolvedAt: Date.now() });
  return { expression };
}

function failedPage(response: ApiResponse<unknown>): ApiResponse<WorkspacePageResponse> {
  return {
    isError: true,
    responseCode: response.responseCode,
    error: response.error,
    originResponseCode: response.originResponseCode,
    data: {
      organizationName: "",
      workspaces: [],
      pageInfo: { hasNextPage: false, totalRecords: 0 },
      statusCounts: {},
      policyCounts: {},
      driftCounts: {},
    },
  };
}

function buildFacetParams(request: WorkspacePageRequest): Record<string, string | boolean | string[]> {
  const params: Record<string, string | boolean | string[]> = {};
  if (request.projectId) params.projectId = request.projectId;
  const search = request.search?.trim();
  if (search) params.search = search;
  if (request.status && request.status !== "All") params.status = request.status;
  if (request.policyStatus && request.policyStatus !== "All") params.policyStatus = request.policyStatus;
  if (request.drift) params.drift = true;
  if (request.driftStatus && request.driftStatus !== "All") params.driftStatus = request.driftStatus;
  if (request.sort === "cost_desc" || request.sort === "cost_asc") params.pricedOnly = true;
  if (request.tagFilters && request.tagFilters.length > 0) {
    params.tag = request.tagFilters.map(({ tagId, value }) => (value ? `${tagId}=${value}` : tagId));
  }
  return params;
}

async function getWorkspaceFacets(request: WorkspacePageRequest): Promise<{
  loaded: boolean;
  statusCounts: Record<string, number>;
  policyCounts: Record<string, number>;
  driftCounts: Record<string, number>;
}> {
  try {
    const response = await axiosAuxiliary.get<{
      statusCounts?: Record<string, number>;
      policyCounts?: Record<string, number>;
      driftCounts?: Record<string, number>;
    }>(apiUrl(`/workspaces/v1/organization/${request.organizationId}/facets`), {
      params: buildFacetParams(request),
      auxClass: "workspace-facets",
    });
    return {
      loaded: true,
      statusCounts: response.data?.statusCounts ?? {},
      policyCounts: response.data?.policyCounts ?? {},
      driftCounts: response.data?.driftCounts ?? {},
    };
  } catch {
    return { loaded: false, statusCounts: {}, policyCounts: {}, driftCounts: {} };
  }
}

async function listWorkspacePage(
  request: WorkspacePageRequest,
  includeStatusCounts = true
): Promise<ApiResponse<WorkspacePageResponse>> {
  const { expression: tagExpression, failed } = await tagFilterExpression(request);
  if (failed) {
    return failedPage(failed);
  }
  const filter = workspaceFilter(request, {}, tagExpression);
  const body = {
    query: `query WorkspacePage(
      $organizationIds: [String]
      $first: StringOrInt
      $after: StringOrInt
      ${filter ? "$filter: String" : ""}
      $sort: String
    ) {
      organization(ids: $organizationIds) {
        edges {
          node {
            name
            workspace(first: $first, after: $after, ${filter ? "filter: $filter," : ""} sort: $sort) {
              edges {
                node {
                  id
                  name
                  description
                  source
                  branch
                  terraformVersion
                  iacType
                  lastJobStatus
                  lastJobDate
                  locked
                  driftStatus
                  policyComplianceStatus
                  driftAdd
                  driftChange
                  driftDestroy
                  driftJobId
                  driftDetectionEnabled
                  driftAutoPaused
                  currentMonthlyCost
                  costCurrency
                  costUpdatedAt
                  workspaceTag { edges { node { tagId value } } }
                  project { edges { node { id name } } }
                }
              }
              pageInfo { endCursor hasNextPage totalRecords }
            }
          }
        }
      }
    }`,
    variables: {
      organizationIds: [request.organizationId],
      first: String(request.first),
      after: String(request.after),
      filter,
      sort: workspaceSortMap[request.sort],
    },
  };

  const [response, facets] = await Promise.all([
    apiPost<typeof body, any>("/graphql/api/v1", body, {
      dataWrapped: true,
      contentType: "application/json",
    }),
    includeStatusCounts
      ? getWorkspaceFacets(request)
      : Promise.resolve<{
          loaded: boolean;
          statusCounts: Record<string, number>;
          policyCounts: Record<string, number>;
          driftCounts: Record<string, number>;
        }>({ loaded: false, statusCounts: {}, policyCounts: {}, driftCounts: {} }),
  ]);

  if (response.isError) {
    return failedPage(response);
  }

  const organization = response.data?.organization?.edges?.[0]?.node;
  const page = organization?.workspace ?? { edges: [], pageInfo: { hasNextPage: false, totalRecords: 0 } };
  const workspaces: WorkspaceListItem[] = page.edges.map(({ node }: any) => ({
    id: node.id,
    name: node.name,
    description: node.description,
    source: node.source ?? "",
    normalizedSource: node.source ? formatSshUrl(node.source) : undefined,
    branch: node.branch,
    terraformVersion: node.terraformVersion,
    iacType: node.iacType ?? "terraform",
    lastStatus: node.lastJobStatus,
    lastRun: node.lastJobDate,
    locked: node.locked,
    policyComplianceStatus: node.policyComplianceStatus,
    driftStatus: node.driftStatus ?? null,
    driftAdd: node.driftAdd ?? null,
    driftChange: node.driftChange ?? null,
    driftDestroy: node.driftDestroy ?? null,
    driftJobId: node.driftJobId ?? null,
    driftDetectionEnabled: node.driftDetectionEnabled ?? false,
    driftAutoPaused: node.driftAutoPaused ?? false,
    currentMonthlyCost: node.currentMonthlyCost != null ? Number(node.currentMonthlyCost) : null,
    costCurrency: node.costCurrency ?? null,
    costUpdatedAt: node.costUpdatedAt ?? null,
    tags: toTagBindings(node.workspaceTag?.edges),
    projectId: node.project?.edges?.[0]?.node?.id,
    projectName: node.project?.edges?.[0]?.node?.name,
  }));

  const facetsLoaded = includeStatusCounts ? facets.loaded : true;
  const fallbackAll = page.pageInfo?.totalRecords ?? 0;
  const statusCounts: Record<string, number> = includeStatusCounts
    ? {
        All: facets.loaded ? (facets.statusCounts.All ?? 0) : fallbackAll,
        ...Object.fromEntries(STATUS_COUNT_KEYS.map((key) => [key, facets.statusCounts[key] ?? 0])),
        ...(request.drift !== undefined
          ? { drifted: facets.statusCounts.drifted ?? facets.driftCounts.drifted ?? 0 }
          : {}),
      }
    : {
        All: 0,
        ...Object.fromEntries(STATUS_COUNT_KEYS.map((key) => [key, 0])),
        ...(request.drift !== undefined ? { drifted: 0 } : {}),
      };
  const policyCounts: Record<string, number> = {
    All: includeStatusCounts ? (facets.loaded ? (facets.policyCounts.All ?? 0) : fallbackAll) : 0,
    ...Object.fromEntries(
      POLICY_COUNT_KEYS.map((key) => [key, includeStatusCounts ? (facets.policyCounts[key] ?? 0) : 0])
    ),
  };

  return {
    isError: false,
    responseCode: response.responseCode,
    data: {
      organizationName: organization?.name ?? "",
      workspaces,
      pageInfo: page.pageInfo,
      statusCounts,
      policyCounts,
      facetsLoaded,
      ...(request.driftStatus !== undefined
        ? {
            driftCounts: {
              All: includeStatusCounts ? (facets.loaded ? (facets.driftCounts.All ?? 0) : fallbackAll) : 0,
              ...Object.fromEntries(
                DRIFT_COUNT_KEYS.map((key) => [key, includeStatusCounts ? (facets.driftCounts[key] ?? 0) : 0])
              ),
            },
          }
        : {}),
    },
  };
}

// Used by the bulk move, which reports each workspace itself, so a failure must not take over the page.
async function assignWorkspaceToProject(orgId: string, workspaceId: string, projectId: string): Promise<void> {
  await axiosAuxiliary.patch(
    `organization/${orgId}/workspace/${workspaceId}/relationships/project`,
    { data: { type: "project", id: projectId } },
    { headers: { "Content-Type": "application/vnd.api+json" } }
  );
}

async function removeWorkspaceFromProject(orgId: string, workspaceId: string): Promise<void> {
  await axiosAuxiliary.patch(
    `organization/${orgId}/workspace/${workspaceId}/relationships/project`,
    { data: null },
    { headers: { "Content-Type": "application/vnd.api+json" } }
  );
}

async function getCostSummary(
  organizationId: string,
  projectId?: string | null
): Promise<ApiResponse<WorkspaceCostSummary>> {
  try {
    const response = await axiosAuxiliary.get<WorkspaceCostSummary>(
      apiUrl(`/cost/v1/organization/${organizationId}/cost-summary`),
      {
        params: projectId ? { projectId } : undefined,
        auxClass: "cost-summary",
      }
    );
    return {
      isError: false,
      responseCode: response.status,
      data: response.data,
    };
  } catch (err: any) {
    return {
      isError: true,
      responseCode: err?.response?.status ?? 500,
      error: {
        status: String(err?.response?.status ?? 500),
        message: err?.message ?? "Failed to load cost summary",
      },
      data: undefined,
    };
  }
}

const methods = {
  listWorkspaces,
  listWorkspacePage,
  getCostSummary,
  clearTagFilterCache,
  assignWorkspaceToProject,
  removeWorkspaceFromProject,
};

export default methods;
