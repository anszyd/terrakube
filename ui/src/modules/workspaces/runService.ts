import axiosInstance from "@/config/axiosConfig";
import { FlatJob, JobStatus, JobVia, formatJobVia } from "@/domain/types";
import { getIaCNameById } from "@/domain/Workspaces/Workspaces";
import { relativeTime } from "@/modules/utils/dates";
import quoteRsql from "@/modules/workspaces/utils/quoteRsql";

// Without planDurationMs/applyDurationMs, which would load every job's steps.
export const JOB_FIELDS =
  "fields[job]=status,via,comments,createdBy,createdDate,updatedDate,commitId,templateReference,approvedBy," +
  "approvedAt,approvalTeam,prCommentError,prNumber,planAdd,planChange,planDestroy,driftResult";

const ACTIVE_STATUS_FILTER = [
  JobStatus.WaitingApproval,
  JobStatus.Approved,
  JobStatus.Running,
  JobStatus.Queue,
  JobStatus.Pending,
].join(",");

const CLI_JOB_COMMENT = "terraform-cli";

function getJobComment(comments: unknown): string | undefined {
  if (typeof comments !== "string") return undefined;
  const firstLine = comments.trim().split("\n")[0].trim();
  return firstLine && firstLine !== CLI_JOB_COMMENT ? firstLine : undefined;
}

export function mapJobResource(element: any, iacType?: string): FlatJob {
  const jobVia = element.attributes?.via;
  const isNonUi = jobVia && jobVia !== JobVia.Ui && jobVia !== "UI";
  return {
    id: element.id,
    title:
      getJobComment(element.attributes?.comments) ??
      (isNonUi ? "Triggered via " + formatJobVia(jobVia) : "Queue manually using " + getIaCNameById(iacType ?? "")),
    commitId: element.attributes?.commitId,
    stepNumber: element.attributes?.stepNumber,
    latestChange: relativeTime(element.attributes?.createdDate),
    ...element.attributes,
  };
}

export type RunsPageParams = {
  page: number;
  pageSize: number;
  status?: string;
  templateIds?: string[];
  search?: string;
  iacType?: string;
};

export type RunsPageResult = {
  jobs: FlatJob[];
  totalRecords: number;
};

function buildRunsFilter(params: Pick<RunsPageParams, "status" | "templateIds" | "search">): string | undefined {
  const clauses: string[] = [];
  if (params.status && params.status !== "All") {
    clauses.push(`status==${quoteRsql(params.status)}`);
  }
  if (params.templateIds && params.templateIds.length > 0) {
    clauses.push(`templateReference=in=(${params.templateIds.map(quoteRsql).join(",")})`);
  }
  const search = params.search?.trim();
  if (search) {
    const idMatch = /^#?(\d+)$/.exec(search);
    if (idMatch) {
      clauses.push(`id==${idMatch[1]}`);
    } else {
      const pattern = quoteRsql(`*${search}*`);
      clauses.push(`(comments=ini=${pattern},createdBy=ini=${pattern},commitId=ini=${pattern})`);
    }
  }
  return clauses.length > 0 ? clauses.join(";") : undefined;
}

export async function listWorkspaceRunsPage(
  organizationId: string,
  workspaceId: string,
  params: RunsPageParams
): Promise<RunsPageResult> {
  const filter = buildRunsFilter(params);
  const query = [
    `page[number]=${params.page}`,
    `page[size]=${params.pageSize}`,
    "page[totals]",
    "sort=-id",
    filter ? `filter[job]=${encodeURIComponent(filter)}` : undefined,
    JOB_FIELDS,
  ]
    .filter(Boolean)
    .join("&");
  const response = await axiosInstance.get(`organization/${organizationId}/workspace/${workspaceId}/job?${query}`);
  const data = response.data?.data ?? [];
  const totalRecords = response.data?.meta?.page?.totalRecords ?? data.length;
  return {
    jobs: data.map((el: any) => mapJobResource(el, params.iacType)),
    totalRecords,
  };
}

/**
 * Loads only active runs plus the newest 20 runs for the Overview card and "Recent runs" metrics
 * so a workspace with thousands of historical runs never transfers its full job history.
 */
export async function fetchWorkspaceOverviewRuns(
  organizationId: string,
  workspaceId: string,
  iacType?: string
): Promise<FlatJob[]> {
  const base = `organization/${organizationId}/workspace/${workspaceId}/job`;
  const [activeResp, recentResp] = await Promise.all([
    axiosInstance.get(`${base}?filter[job]=status=in=(${ACTIVE_STATUS_FILTER})&page[size]=20&sort=id&${JOB_FIELDS}`),
    axiosInstance.get(`${base}?page[size]=20&sort=-id&${JOB_FIELDS}`),
  ]);
  const byId = new Map<string, FlatJob>();
  for (const el of [...(activeResp.data?.data ?? []), ...(recentResp.data?.data ?? [])]) {
    byId.set(String(el.id), mapJobResource(el, iacType));
  }
  return [...byId.values()].sort((a, b) => Number(b.id) - Number(a.id));
}
