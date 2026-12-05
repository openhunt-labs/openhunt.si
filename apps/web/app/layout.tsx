import type { Metadata, Viewport } from "next";
import "@fontsource-variable/inter";
import "@fontsource-variable/jetbrains-mono";
import { AppShell } from "@/components/AppShell";
import { THEME_INIT_SCRIPT } from "@/components/ThemeToggle";
import { SITE } from "@/lib/site";
import "./globals.css";

export const metadata: Metadata = {
  metadataBase: new URL(SITE.url),
  title: { default: `OpenHunt · ${SITE.tagline}`, template: "%s · OpenHunt" },
  description: SITE.description,
  applicationName: "OpenHunt",
  authors: [{ name: SITE.author, url: SITE.twitter }],
  manifest: "/manifest.webmanifest",
  openGraph: {
    type: "website",
    siteName: "OpenHunt",
    title: `OpenHunt · ${SITE.tagline}`,
    description: SITE.description,
    url: SITE.url,
  },
  twitter: {
    card: "summary_large_image",
    creator: `@${SITE.twitterHandle}`,
    title: `OpenHunt · ${SITE.tagline}`,
    description: SITE.description,
  },
  robots: { index: true, follow: true },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f3f1ec" },
    { media: "(prefers-color-scheme: dark)", color: "#121211" },
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="font-sans">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
