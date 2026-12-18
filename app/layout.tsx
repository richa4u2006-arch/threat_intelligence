import "@fontsource-variable/inter/index.css";
import "./style.css";
import "./tools.css";
export const metadata = {
  title: "AegisTrace — Security checks",
  robots: "noindex,nofollow",
};
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
