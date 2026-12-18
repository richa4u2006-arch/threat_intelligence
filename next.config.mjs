export default (phase) => ({
  devIndicators: false,
  agentRules: false,
  experimental: { agentUpgrade: false },
  outputFileTracingRoot: process.cwd(),
  ...(phase === "phase-development-server"
    ? {
        async rewrites() {
          const api = ["config", "check", "batch", "dashboard", "records"].map((route) => ({
            source: `/api/${route}`,
            destination: `http://127.0.0.1:8342/api/${route}`,
          }));
          return [...api, { source: "/dashboard/ioc%20checker", destination: "/" },
            { source: "/dashboard/ioc-checker", destination: "/" }];
        },
      }
    : { output: "export" }),
});
