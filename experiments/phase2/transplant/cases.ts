import type { Mode } from "./support.ts";
export interface HostCase { id: string; family: string[]; mode: Mode; tool?: "short" | "long"; repeat?: boolean; short?: boolean; seedText?: string; cancelBefore?: boolean }
export const hostCases: HostCase[] = [
  {id:"short",family:["F01"],mode:"normal",short:true},
  {id:"shortNonempty",family:["F01"],mode:"normal",short:true,seedText:"SHORT_HISTORY_MARKER"},
  {id:"normal",family:["F02"],mode:"normal"},
  {id:"tool",family:["F04"],mode:"normal",tool:"short"},
  {id:"long",family:["F05"],mode:"normal",tool:"long"},
  {id:"prior",family:["F07","F08"],mode:"normal",repeat:true},
  {id:"error",family:["F11"],mode:"error"},
  {id:"length",family:["F12"],mode:"length"},
  {id:"toolCall",family:["F13"],mode:"toolCall"},
  {id:"empty",family:["F13"],mode:"empty"},
  {id:"cancelBefore",family:["F14"],mode:"abort",cancelBefore:true},
  {id:"cancelDuring",family:["F15"],mode:"abort"},
  {id:"unavailable",family:["F16"],mode:"unavailable"},
];
