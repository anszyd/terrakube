import axiosInstance from "@/config/axiosConfig";
import { fetchWorkspaceOverviewRuns, listWorkspaceRunsPage } from "../runService";

jest.mock("@/config/axiosConfig", () => ({
  __esModule: true,
  default: { get: jest.fn() },
}));

const get = axiosInstance.get as jest.Mock;

describe("runService", () => {
  beforeEach(() => get.mockReset());

  it("queries server-paginated jobs with RSQL status, template, and #id search filters", async () => {
    get.mockResolvedValueOnce({
      data: {
        data: [
          {
            id: "42",
            attributes: { status: "completed", via: "UI", createdDate: "2026-10-04T10:00:00Z" },
          },
        ],
        meta: { page: { totalRecords: 120 } },
      },
    });

    const result = await listWorkspaceRunsPage("org-1", "ws-1", {
      page: 2,
      pageSize: 10,
      status: "completed",
      templateIds: ["tpl-1"],
      search: "#42",
      iacType: "terraform",
    });

    expect(result.totalRecords).toBe(120);
    expect(result.jobs).toHaveLength(1);
    expect(result.jobs[0].id).toBe("42");
    const url = get.mock.calls[0][0] as string;
    expect(url).toContain("organization/org-1/workspace/ws-1/job?");
    expect(url).toContain("page[number]=2");
    expect(url).toContain("page[size]=10");
    expect(url).toContain("page[totals]");
    expect(url).toContain("sort=-id");
    expect(decodeURIComponent(url)).toContain('status=="completed"');
    expect(decodeURIComponent(url)).toContain('templateReference=in=("tpl-1")');
    expect(decodeURIComponent(url)).toContain("id==42");
  });

  it("fetches only active runs and newest 20 runs for overview without full history", async () => {
    get
      .mockResolvedValueOnce({
        data: {
          data: [
            { id: "10", attributes: { status: "waitingApproval", via: "UI", createdDate: "2026-10-04T10:00:00Z" } },
          ],
        },
      })
      .mockResolvedValueOnce({
        data: {
          data: [
            { id: "12", attributes: { status: "completed", via: "UI", createdDate: "2026-10-04T10:05:00Z" } },
            { id: "10", attributes: { status: "waitingApproval", via: "UI", createdDate: "2026-10-04T10:00:00Z" } },
          ],
        },
      });

    const jobs = await fetchWorkspaceOverviewRuns("org-1", "ws-1", "terraform");
    expect(jobs.map((j) => j.id)).toEqual(["12", "10"]);
    expect(get).toHaveBeenCalledTimes(2);
    expect(get.mock.calls[0][0]).toContain("page[size]=20");
    expect(get.mock.calls[1][0]).toContain("page[size]=20&sort=-id");
  });

  it("handles all-digit SHA, 32-bit int cap on #id, and via=in= search", async () => {
    get.mockResolvedValue({ data: { data: [], meta: { page: { totalRecords: 0 } } } });

    await listWorkspaceRunsPage("org-1", "ws-1", { page: 1, pageSize: 10, search: "1234567" });
    const digitsUrl = decodeURIComponent(get.mock.calls[0][0] as string);
    expect(digitsUrl).toContain("id==1234567");
    expect(digitsUrl).toContain('commitId=ini="*1234567*"');

    await listWorkspaceRunsPage("org-1", "ws-1", { page: 1, pageSize: 10, search: "#999999999999" });
    const overflowUrl = decodeURIComponent(get.mock.calls[1][0] as string);
    expect(overflowUrl).toContain("id==0");

    await listWorkspaceRunsPage("org-1", "ws-1", { page: 1, pageSize: 10, search: "github" });
    const viaUrl = decodeURIComponent(get.mock.calls[2][0] as string);
    expect(viaUrl).toContain("via=in=");
    expect(viaUrl).toContain('"Github"');
  });
});
