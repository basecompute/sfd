/** Incremental parser for the `text/event-stream` format (WHATWG HTML, "Server-sent events"). */

export type SseMessage = {
  event: string;
  data: string;
  id: string | null;
  retry: number | null;
};

export type SseParserHandlers = {
  onMessage: (message: SseMessage) => void;
  onComment?: (text: string) => void;
  onOversize?: () => void;
};

export class SseParser {
  private buffer = '';
  private data: string[] = [];
  private event = '';
  private id: string | null = null;
  private retry: number | null = null;
  private sawField = false;
  private firstChunk = true;

  private dataChars = 0;
  private skippingLine = false;
  private oversizeMessage = false;

  constructor(
    private readonly handlers: SseParserHandlers,
    private readonly maxMessageChars = Number.POSITIVE_INFINITY,
  ) {}

  push(chunk: string): void {
    if (this.firstChunk) {
      this.firstChunk = false;
      if (chunk.charCodeAt(0) === 0xfeff) chunk = chunk.slice(1);
    }
    if (this.skippingLine) {
      const nl = chunk.search(/[\r\n]/);
      if (nl === -1) return;
      this.skippingLine = false;
      chunk = chunk.slice(nl);
    }
    this.buffer += chunk;
    let start = 0;
    for (let i = 0; i < this.buffer.length; i++) {
      const c = this.buffer.charCodeAt(i);
      if (c === 10 /* \n */ || c === 13 /* \r */) {
        if (c === 13 && i === this.buffer.length - 1) break;
        const line = this.buffer.slice(start, i);
        if (c === 13 && this.buffer.charCodeAt(i + 1) === 10) i++;
        start = i + 1;
        this.line(line);
      }
    }
    this.buffer = this.buffer.slice(start);
    if (this.buffer.length > this.maxMessageChars) {
      this.buffer = '';
      this.skippingLine = true;
      this.oversizeMessage = true;
    }
  }

  reset(): void {
    this.buffer = '';
    this.clearMessage();
    this.firstChunk = true;
  }

  private clearMessage(): void {
    this.data = [];
    this.dataChars = 0;
    this.oversizeMessage = false;
    this.event = '';
    this.id = null;
    this.retry = null;
    this.sawField = false;
  }

  private line(line: string): void {
    if (line === '') {
      this.dispatch();
      return;
    }
    if (line.startsWith(':')) {
      this.handlers.onComment?.(line.slice(1).trimStart());
      return;
    }
    const colon = line.indexOf(':');
    let field = line;
    let value = '';
    if (colon !== -1) {
      field = line.slice(0, colon);
      value = line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
    }
    switch (field) {
      case 'data':
        this.dataChars += value.length;
        if (this.dataChars > this.maxMessageChars) {
          this.oversizeMessage = true;
          this.data = [];
        } else if (!this.oversizeMessage) this.data.push(value);
        this.sawField = true;
        break;
      case 'event':
        this.event = value;
        this.sawField = true;
        break;
      case 'id':
        if (!value.includes('\u0000')) this.id = value;
        this.sawField = true;
        break;
      case 'retry':
        if (/^\d+$/.test(value)) this.retry = Number(value);
        this.sawField = true;
        break;
      default:
        break;
    }
  }

  private dispatch(): void {
    if (this.oversizeMessage) {
      this.clearMessage();
      this.handlers.onOversize?.();
      return;
    }
    if (!this.sawField) {
      this.clearMessage();
      return;
    }
    const message: SseMessage = {
      event: this.event || 'message',
      data: this.data.join('\n'),
      id: this.id,
      retry: this.retry,
    };
    this.clearMessage();
    this.handlers.onMessage(message);
  }
}
