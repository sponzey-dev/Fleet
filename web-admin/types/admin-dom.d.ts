import type { CatalogActionApi, CatalogActionOptions, CatalogJobApi, CatalogJobOptions, CatalogReadApi, CatalogLevel, CatalogSource, CatalogRevision, CatalogDocument } from "./catalog.js";
import type { TimerClock } from "./ui-clock.js";

/** Minimal DOM effect ports shared by real HTML and focused element doubles. */
export interface PanelEvents {
  addEventListener(type:string,listener:EventListener):void;
  removeEventListener(type:string,listener:EventListener):void;
}
export interface PanelText { textContent:string|null }
export interface PanelFocus {
  ownerDocument?:{readonly activeElement:unknown};
  focus(options?:FocusOptions):void;
}
export interface PanelAttributes { setAttribute(name:string,value:string):void }
export interface PanelButton extends PanelEvents,PanelText,PanelFocus {
  disabled:boolean;
  hidden?:boolean;
}
export interface PanelInput extends PanelEvents { value:string; disabled:boolean }
export interface PanelCheckbox extends PanelInput { checked:boolean }
export interface PanelHtml { innerHTML:string }
export interface PanelOutput extends PanelText { scrollTop:number; scrollLeft:number }
export interface PanelRow extends PanelAttributes {
  dataset:Record<string,string|undefined>;
  classList:{toggle(name:string,force?:boolean):boolean|void};
}
export interface PanelList extends PanelHtml,PanelEvents,PanelFocus {
  querySelectorAll(selector:string):Iterable<unknown>;
  contains(row:unknown):boolean;
}
export interface CatalogReadElements { list:PanelList;status:PanelText;first:PanelButton;next:PanelButton;retry:PanelButton }
export interface CatalogPanelSelection {
  selectedSource:Pick<CatalogSource,"id"|"active_commit">|null;
  selectedRevision:Pick<CatalogRevision,"commit"|"state">|null;
  selectedDocument:{path:string}|null;
  selectionStale:boolean;
}
export interface CatalogJobSelection extends CatalogPanelSelection { selectedDocument:CatalogDocument|null }
export interface CatalogJobElements {
  panel:PanelAttributes&{hidden:boolean};
  reference:PanelText;
  selector:PanelInput;
  preview:PanelHtml;
  body:PanelText;
  confirm:PanelCheckbox;
  review:PanelButton&PanelAttributes;submit:PanelButton&PanelAttributes;check:PanelButton&PanelAttributes;retry:PanelButton&PanelAttributes;reset:PanelButton&PanelAttributes;
  status:PanelText&PanelFocus;
}
export interface CatalogActionElements {
  form:PanelEvents&{querySelectorAll(selector:string):Iterable<unknown>};
  status:PanelText&PanelFocus&{dataset:Record<string,string|undefined>};
  operation:PanelText;
  check:PanelButton;stop:PanelButton;resume:PanelButton;confirm:PanelButton;cancel:PanelButton;
  dialog:PanelEvents&{open:boolean;showModal():void;close():void};
  details:PanelText;
  fields:{sourceId:PanelInput;operationId:PanelInput;url:PanelInput;reference:PanelInput;commit:PanelInput};
}
export type CatalogPanelElements = Record<CatalogLevel,CatalogReadElements> & {
  selection:PanelText;actions?:CatalogActionElements;execution?:CatalogJobElements;
};
export interface CatalogPanelOptions {
  apiClient:CatalogReadApi&Partial<CatalogActionApi&CatalogJobApi>;
  elements:CatalogPanelElements;
  clock?:TimerClock;
  onJobCreated?:CatalogJobOptions["onCreated"];
}
export interface CatalogJobPanelOptions {
  apiClient:CatalogJobApi;elements:CatalogJobElements;clock?:TimerClock;
  makeJobId?:CatalogJobOptions["makeJobId"];onCreated?:CatalogJobOptions["onCreated"];
}
export interface CatalogActionPanelOptions {
  apiClient:CatalogActionApi;elements:CatalogActionElements;clock?:CatalogActionOptions['clock'];
  onCommitted?:CatalogActionOptions["onCommitted"];
}
export interface ObservationElements {
  status:PanelText;lastUpdated:PanelText;pause:PanelButton;resume:PanelButton;
  audit?:PanelButton;
  output:PanelOutput;targets:PanelHtml;artifacts:PanelHtml;
  history?:PanelButton;nextPage?:PanelButton;outputInfo?:PanelText&{hidden:boolean};
  command?:PanelHtml&{hidden:boolean};provenance?:PanelText&{hidden?:boolean};
}
export interface PanelSubmitter extends PanelFocus { value:string }
