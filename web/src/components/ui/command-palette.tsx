import { useMemo } from "react";
import { Command } from "cmdk";
import * as Dialog from "@radix-ui/react-dialog";
import { Search } from "lucide-react";

export interface CommandItem {
  id: string;
  label: string;
  group: string;
  shortcut?: string;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  items: CommandItem[];
  onOpenChange: (open: boolean) => void;
}

export function CommandPalette({ open, items, onOpenChange }: CommandPaletteProps) {
  const groups = useMemo(() => {
    const map = new Map<string, CommandItem[]>();
    for (const item of items) {
      const list = map.get(item.group) ?? [];
      list.push(item);
      map.set(item.group, list);
    }
    return Array.from(map.entries());
  }, [items]);

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="cmd-backdrop" />
        <Dialog.Content className="cmd-dialog-wrap" aria-label="Command palette">
          <Dialog.Title className="sr-only">Command palette</Dialog.Title>
          <Dialog.Description className="sr-only">
            Jump to views or run operator actions
          </Dialog.Description>
          <Command className="cmd-dialog" label="Command palette">
            <div className="cmd-input-row">
              <Search size={15} color="var(--ink-muted)" />
              <Command.Input
                className="cmd-input"
                placeholder="Jump to view or run an operator action…"
              />
              <span className="kbd">ESC</span>
            </div>
            <Command.List className="cmd-list">
              <Command.Empty className="empty-state" style={{ padding: 20 }}>
                No matching commands.
              </Command.Empty>
              {groups.map(([groupName, groupItems]) => (
                <Command.Group key={groupName} heading={groupName} className="cmd-group">
                  {groupItems.map((item) => (
                    <Command.Item
                      key={item.id}
                      value={`${item.group} ${item.label}`}
                      className="cmd-item"
                      onSelect={() => {
                        item.run();
                        onOpenChange(false);
                      }}
                    >
                      <span>{item.label}</span>
                      {item.shortcut && <span className="kbd">{item.shortcut}</span>}
                    </Command.Item>
                  ))}
                </Command.Group>
              ))}
            </Command.List>
          </Command>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
