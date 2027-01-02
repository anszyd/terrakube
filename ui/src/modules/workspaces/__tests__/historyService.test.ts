import axiosInstance from "@/config/axiosConfig";
import { fetchLatestWorkspaceHistory, listWorkspaceHistoryPage } from "../historyService";

jest.mock("@/config/axiosConfig", () => ({
  __esModule: true,
  default: { get: jest.fn() },
}));

const get = axiosInstance.get as jest.Mock;

describe("historyService", () => {
  beforeEach(() => get.mockReset());

  it("queries server-paginated history ordered by -createdDate,-serial with totals and no dead via field", async () => {
    get.mockResolvedValueOnce({
      data: {
        data: [
          {
            id: "hist-2",
            attributes: {
              jobReference: "12",
              output: "https://api.test/tfstate/2.json",
              createdBy: "alice",
              createdDate: "2026-10-04T10:00:00Z",
              serial: 2,
            },
          },
        ],
        meta: { page: { totalRecords: 55 } },
      },
    });

    const result = await listWorkspaceHistoryPage("org-1", "ws-1", 2, 20, "terraform");

    expect(result.totalRecords).toBe(55);
    expect(result.items).toHaveLength(1);
    expect(result.items[0].id).toBe("hist-2");
    expect(result.items[0].title).toBe("Queue manually using Terraform");
    const url = get.mock.calls[0][0] as string;
    expect(url).toContain("organization/org-1/workspace/ws-1/history?");
    expect(url).toContain("page[number]=2");
    expect(url).toContain("page[size]=20");
    expect(url).toContain("page[totals]");
    expect(url).toContain("sort=-createdDate,-serial");
    expect(url).toContain("fields[history]=jobReference,output,createdBy,createdDate,serial");
    expect(url).not.toContain("via");
  });

  it("fetches only the single newest history row and total count for overview", async () => {
    get.mockResolvedValueOnce({
      data: {
        data: [
          {
            id: "hist-9",
            attributes: {
              jobReference: "99",
              output: "https://api.test/tfstate/9.json",
              createdBy: "bob",
              createdDate: "2026-10-05T12:00:00Z",
              serial: 9,
            },
          },
        ],
        meta: { page: { totalRecords: 500 } },
      },
    });

    const result = await fetchLatestWorkspaceHistory("org-1", "ws-1", "tofu");

    expect(result.totalRecords).toBe(500);
    expect(result.latest?.id).toBe("hist-9");
    expect(result.latest?.title).toBe("Queue manually using OpenTofu");
    expect(get.mock.calls[0][0]).toContain("page[number]=1&page[size]=1&page[totals]&sort=-createdDate,-serial");
  });
});
