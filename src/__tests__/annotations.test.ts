import { describe, expect, it } from 'vitest';
import { ALL_TOOLS } from '../tools/index.js';

describe('tool annotations', () => {
  it('labels every tool read-only', () => {
    expect(ALL_TOOLS.length).toBeGreaterThan(0);
    for (const tool of ALL_TOOLS) {
      expect(tool.annotations, tool.name).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
      });
    }
  });

  it('has no tool named as a change', () => {
    const writeVerb = /^bitdefender_(create|update|delete|remove|add|set|move|restore|isolate|start|stop|run)_/;
    expect(ALL_TOOLS.filter((t) => writeVerb.test(t.name)).map((t) => t.name)).toEqual([]);
  });
});
