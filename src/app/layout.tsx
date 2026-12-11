import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = { title: "AgentVault — Secrets for agents", description: "Securely provision secrets to AI agents and teams." };
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="es"><body>{children}</body></html>;
}
