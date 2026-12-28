import type { NextConfig } from "next";
import { basePath } from "./src/base-path";

const nextConfig: NextConfig = {
  // GitHub Pages only serves static files, under /<repo-name>.
  output: "export",
  basePath,
  images: { unoptimized: true },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
