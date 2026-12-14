/** A fixed-capacity ring buffer bounded by row count AND by bytes. */
export class RingBuffer<T> {
  private readonly items: (T | undefined)[];
  private readonly sizes: Float64Array;
  private head = 0;
  private length = 0;
  private bytesUsed = 0;
  evicted = 0;
  appended = 0;
  version = 0;

  constructor(
    readonly capacity: number,
    readonly maxBytes: number,
  ) {
    if (!Number.isInteger(capacity) || capacity < 1) throw new Error('capacity must be a positive integer');
    if (!(maxBytes > 0)) throw new Error('maxBytes must be positive');
    this.items = new Array<T | undefined>(capacity);
    this.sizes = new Float64Array(capacity);
  }

  get size(): number {
    return this.length;
  }

  get bytes(): number {
    return this.bytesUsed;
  }

  push(item: T, bytes: number): number {
    const b = Math.max(0, bytes);
    if (b > this.maxBytes) return 0;
    let evicted = 0;
    while (this.length > 0 && (this.length >= this.capacity || this.bytesUsed + b > this.maxBytes)) {
      this.evictOldest();
      evicted++;
    }
    const slot = (this.head + this.length) % this.capacity;
    this.items[slot] = item;
    this.sizes[slot] = b;
    this.length++;
    this.bytesUsed += b;
    this.appended++;
    this.version++;
    return evicted;
  }

  private evictOldest(): void {
    this.items[this.head] = undefined;
    this.bytesUsed -= this.sizes[this.head]!;
    this.sizes[this.head] = 0;
    this.head = (this.head + 1) % this.capacity;
    this.length--;
    this.evicted++;
  }

  at(i: number): T | undefined {
    if (i < 0 || i >= this.length) return undefined;
    return this.items[(this.head + i) % this.capacity];
  }

  seqAt(i: number): number {
    return this.evicted + i;
  }

  clear(): void {
    for (let i = 0; i < this.capacity; i++) this.items[i] = undefined;
    this.sizes.fill(0);
    this.head = 0;
    this.length = 0;
    this.bytesUsed = 0;
    this.version++;
  }
}
