import { StatusProvider } from "@/components/layout/status-context";
import { AppShell } from "@/components/layout/AppShell";
import "./globals.css";

export const metadata = { title: "AutoSOC", description: "AutoSOC detection-improvement workflow console" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-surface focus:p-sm">Skip to content</a>
        <StatusProvider>
          <AppShell>{children}</AppShell>
        </StatusProvider>
      </body>
    </html>
  );
}
