// Übernommen aus wingman-chat (MIT License, Copyright (c) 2024 Adrian Liechti).
import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
