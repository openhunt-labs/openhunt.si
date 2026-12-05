import type { Metadata } from "next";
import { PageHead } from "@/components/ui";
import { ToolListPage } from "@/components/Workspace";

export const metadata: Metadata = { title: "Recent tools", robots: { index: false } };

export default function RecentPage() {
  return (
    <div className="mx-auto max-w-[1280px] px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
      <PageHead label="Stored only in this browser" title="Recent">
        The tools you opened lately. This list lives in IndexedDB on your device, never on a server.
      </PageHead>
      <ToolListPage kind="recents" />
    </div>
  );
}
