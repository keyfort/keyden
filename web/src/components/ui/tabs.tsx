import type { ComponentPropsWithoutRef } from "react";
import * as TabsPrimitive from "@radix-ui/react-tabs";

export const Tabs = TabsPrimitive.Root;
export const TabsContent = TabsPrimitive.Content;

interface TabsListProps extends ComponentPropsWithoutRef<typeof TabsPrimitive.List> {
  variant?: "underline" | "segmented";
}

export function TabsList({ variant = "underline", className, ...props }: TabsListProps) {
  const base = variant === "underline" ? "page-tabs" : "segmented";
  return <TabsPrimitive.List className={className ? `${base} ${className}` : base} {...props} />;
}

interface TabsTriggerProps extends ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger> {
  variant?: "underline" | "segmented";
}

export function TabsTrigger({ variant = "underline", className, ...props }: TabsTriggerProps) {
  const base = variant === "underline" ? "page-tab" : "segmented-btn";
  return <TabsPrimitive.Trigger className={className ? `${base} ${className}` : base} {...props} />;
}
