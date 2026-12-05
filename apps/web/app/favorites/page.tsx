import type { Metadata } from "next";
import { PageHead } from "@/components/ui";
import { ToolListPage } from "@/components/Workspace";

export const metadata: Metadata = { title: "Favorites", robots: { index: false } };

export default function FavoritesPage() {
  return (
    <div className="mx-auto max-w-[1280px] px-4 py-8 sm:px-6 lg:px-8 lg:py-10">
      <PageHead label="Stored only in this browser" title="Favorites">
        Tools you starred. Pinned tools also appear on the dashboard under “Your tools”.
      </PageHead>
      <ToolListPage kind="favorites" />
    </div>
  );
}
