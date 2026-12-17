import type { SampleApp } from '../api/types';

interface Props {
  samples: SampleApp[];
  selectedId: string;
  onSelect: (id: string) => void;
  disabled: boolean;
}

const VARIANT_STYLE = {
  vulnerable: 'text-danger',
  secure: 'text-ok',
} as const;

export function SampleSelector({ samples, selectedId, onSelect, disabled }: Props) {
  return (
    <fieldset disabled={disabled} className="space-y-2">
      <legend className="sr-only">Sample application</legend>
      {samples.map((sample) => {
        const checked = sample.id === selectedId;
        return (
          <label
            key={sample.id}
            className={`block cursor-pointer rounded-md border p-3 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-accent ${
              checked
                ? 'border-accent/60 bg-accent/5'
                : 'border-panel-border hover:border-ink-muted/50'
            } ${disabled ? 'cursor-not-allowed opacity-60' : ''}`}
          >
            <span className="flex items-center gap-3">
              <input
                type="radio"
                name="sample"
                value={sample.id}
                checked={checked}
                onChange={() => {
                  onSelect(sample.id);
                }}
                className="accent-accent"
              />
              <span className="font-medium">{sample.name}</span>
              <span className={`ml-auto font-mono text-xs ${VARIANT_STYLE[sample.variant]}`}>
                {sample.variant}
              </span>
            </span>
            <span className="mt-1 block pl-7 text-sm text-ink-muted">{sample.description}</span>
            <span className="mt-1 block pl-7 font-mono text-xs text-ink-muted">{sample.id}</span>
          </label>
        );
      })}
    </fieldset>
  );
}
