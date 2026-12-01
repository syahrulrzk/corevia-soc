"use client";

import dynamic from "next/dynamic";
import { useTheme } from "next-themes";
import { useMounted } from "@/lib/use-mounted";

const AcidSquares = dynamic(() => import("@/components/AcidSquares"), { ssr: false });

export function LoginBackground() {
  const { resolvedTheme } = useTheme();
  if (!useMounted()) return null;
  const light = resolvedTheme === "light";

  return (
    <div aria-hidden="true" className="absolute inset-0">
      <AcidSquares
        color={light ? "#F5F0E8" : "#14100E"}
        accentColor="#F4511E"
        secondaryColor="#B96732"
        lightMode={light}
        detail="low"
        speed={0.5}
      />
    </div>
  );
}
