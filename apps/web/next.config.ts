import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  transpilePackages: ["@openhunt/rules-core", "@openhunt/triage-detect"],
  poweredByHeader: false,
};

export default nextConfig;
