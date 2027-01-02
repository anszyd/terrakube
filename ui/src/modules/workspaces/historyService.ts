import axiosInstance from "@/config/axiosConfig";
import { FlatJobHistory } from "@/domain/types";
import { getIaCNameById } from "@/domain/Workspaces/Workspaces";
import { relativeTime } from "@/modules/utils/dates";

// Note: History does not have a `via` attribute on the API entity; omit it from sparse fields.
export const HISTORY_FIELDS = "fields[history]=jobReference,output,createdBy,createdDate,serial";

export function formatHistoryTitle(iacType?: string): string {
  return "Queue manually using " + getIaCNameById(iacType ?? "");
}

export function mapHistoryResource(element: any, iacType?: string): FlatJobHistory {
  const attrs = element.attributes ?? {};
  return {
    ...attrs,
    id: element.id,
    title: iacType ? formatHistoryTitle(iacType) : (attrs.title ?? ""),
    relativeDate: relativeTime(attrs.createdDate),
    createdDate: attrs.createdDate,
  };
}

export type HistoryPageResult = {
  items: FlatJobHistory[];
  totalRecords: number;
};

export async function listWorkspaceHistoryPage(
  organizationId: string,
  workspaceId: string,
  page: number,
  pageSize: number,
  iacType?: string
): Promise<HistoryPageResult> {
  const query = [
    `page[number]=${page}`,
    `page[size]=${pageSize}`,
    "page[totals]",
    "sort=-createdDate,-serial",
    HISTORY_FIELDS,
  ].join("&");
  const response = await axiosInstance.get(`organization/${organizationId}/workspace/${workspaceId}/history?${query}`);
  const data = response.data?.data ?? [];
  const totalRecords = response.data?.meta?.page?.totalRecords ?? data.length;
  return {
    items: data.map((el: any) => mapHistoryResource(el, iacType)),
    totalRecords,
  };
}

export async function fetchLatestWorkspaceHistory(
  organizationId: string,
  workspaceId: string,
  iacType?: string
): Promise<{ latest: FlatJobHistory | null; totalRecords: number }> {
  const result = await listWorkspaceHistoryPage(organizationId, workspaceId, 1, 1, iacType);
  return { latest: result.items[0] ?? null, totalRecords: result.totalRecords };
}
