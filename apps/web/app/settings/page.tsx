import type { Metadata } from "next";
import { PageHead } from "@/components/ui";
import { SettingsPanel } from "./SettingsPanel";

export const metadata: Metadata = { title: "Settings", robots: { index: false } };

export default function SettingsPage() {
  return (
    <div className="mx-auto max-w-[860px] px-4 py-8 sm:px-6 lg:py-10">
      <PageHead label="Saved on this device" title="Settings" />
      <SettingsPanel />
    </div>
  );
}
