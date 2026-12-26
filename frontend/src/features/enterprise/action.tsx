import {
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from "react";
import { RequestFailure } from "./api";

/** The place of a reason whose button is no longer on the page. */
export const TOP = "top";

type Status = "idle" | "loading" | "ready" | "failed";
type Used = { button: HTMLElement; section: Element | null };

function focused(): HTMLElement | null {
  const active = document.activeElement;
  return active instanceof HTMLElement &&
    active !== document.body &&
    !active.matches(":disabled")
    ? active
    : null;
}

/** Back to the button that was used, or to the heading of its section when the button is gone. */
function restoreFocus({ button, section }: Used) {
  const target = [
    button,
    section?.querySelector<HTMLElement>("h2"),
    document.querySelector<HTMLElement>("h1"),
  ].find((item) => item?.isConnected && !item.matches(":disabled"));
  if (target && target !== button) target.tabIndex = -1;
  target?.focus();
}

/** Runs one request at a time. The reason of a refusal appears where `problem` is called with the same place, and the
 * keyboard focus, which a disabled button loses, returns to the button. */
export function useAction(
  onExpired: () => void,
  onOutdated?: () => Promise<void>,
) {
  const [state, setState] = useState({
    at: "",
    status: "idle" as Status,
    text: "",
  });
  const used = useRef<Used | null>(null);
  const shown = useRef<HTMLParagraphElement>(null);

  useEffect(() => {
    if (state.status !== "ready" && state.status !== "failed") return;
    if (state.status === "failed" && !shown.current && state.at !== TOP) {
      setState({ ...state, at: TOP });
      return;
    }
    if (used.current && !focused()) restoreFocus(used.current);
    used.current = null;
    // Older browsers and the test environment do not have it.
    shown.current?.scrollIntoView?.({ block: "nearest" });
  }, [state]);

  async function run(at: string, operation: () => Promise<void>) {
    const button = focused();
    used.current = button && { button, section: button.closest("section") };
    setState({ at, status: "loading", text: "" });
    try {
      await operation();
      setState({ at, status: "ready", text: "" });
    } catch (failure) {
      const refused = failure instanceof RequestFailure;
      if (refused && failure.status === 401) {
        onExpired();
        setState({ at, status: "ready", text: "" });
        return;
      }
      // The session of this page is not the one of the browser any more.
      if (refused && failure.code === "CSRF_INVALID")
        await onOutdated?.().catch(() => undefined);
      setState({
        at,
        status: "failed",
        text: refused ? failure.message : "The service could not be reached.",
      });
    }
  }

  function problem(at: string): ReactNode {
    return (
      state.status === "failed" &&
      state.at === at && (
        <p role="alert" ref={shown}>
          {state.text}
        </p>
      )
    );
  }

  return {
    status: state.status,
    busy: state.status === "loading",
    run,
    problem,
  };
}

/** A button for a step that is hard to take back. It asks first, unless `when` says that nothing has to be asked. */
export function ConfirmButton(props: {
  label: string;
  name?: string;
  question: string;
  confirm: string;
  when?: boolean;
  disabled: boolean;
  onConfirm: () => void;
}) {
  const [open, setOpen] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(
    null,
  ) as RefObject<HTMLButtonElement>;
  const question = useId();

  useEffect(() => {
    // The first focus is on Cancel, so a key that is held down never confirms.
    if (open) cancel.current?.focus();
  }, [open]);

  function close(confirmed: boolean) {
    trigger.current?.focus();
    setOpen(false);
    if (confirmed) props.onConfirm();
  }

  return (
    <>
      <button
        type="button"
        ref={trigger}
        disabled={props.disabled}
        aria-label={props.name}
        aria-expanded={props.when === false ? undefined : open}
        onClick={() =>
          props.when === false ? props.onConfirm() : setOpen(!open)
        }
      >
        {props.label}
      </button>
      {open && props.when !== false && (
        <span role="group" aria-labelledby={question} className="confirm">
          <span id={question}>{props.question}</span>
          <button
            type="button"
            disabled={props.disabled}
            onClick={() => close(true)}
          >
            {props.confirm}
          </button>
          <button type="button" ref={cancel} onClick={() => close(false)}>
            Cancel
          </button>
        </span>
      )}
    </>
  );
}
