import type { Metadata } from "next";
import React from "react";

export const metadata: Metadata = {
  title: "SentinelMesh | MittelstandDesk Security Console",
  description: "Dual-Layer AI Agent Security: Go Runtime Sandbox + Residual-Stream Probe Telemetry",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "system-ui, sans-serif", background: "#0b0f17", color: "#e6edf3", margin: 0 }}>
        {children}
      </body>
    </html>
  );
}
