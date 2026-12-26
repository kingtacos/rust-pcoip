#!/bin/sh
# Stand-in for the Claude Code CLI in the overlay self-test. Like the real
# one in the overlay's streaming mode it stays running and reads stream-json
# lines from stdin: it records its arguments (one line per start), answers
# control requests (initialize, interrupt), and for each user message
# records it and replays a recorded `--output-format stream-json` run. A
# message containing "needs approval" first asks permission for a Bash
# command (a `can_use_tool` control request), records the answer and reports
# the outcome instead of the replay.
printf '%s\n' "$(printf '%s' "$*" | tr '\n' ' ')" >> "$OVERLAY_ARGS"
session=7fa7cdce-23b2-4125-a780-78979299f4c6
request_id() { printf '%s' "$1" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p'; }
# Like the real CLI, each user message is reported queued, started and
# completed by its uuid (a message sent during a run is read after it).
message_id() {
    case "$1" in *'"type":"user"'*) printf '%s' "$1" | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p' ;; esac
}
lifecycle() { [ -n "$1" ] && printf '{"type":"command_lifecycle","command_uuid":"%s","state":"%s"}\n' "$1" "$2"; }
while IFS= read -r line; do
    id=$(message_id "$line")
    lifecycle "$id" queued
    lifecycle "$id" started
    case "$line" in
    *'"type":"control_request"'*)
        printf '%s\n' "$line" >> "$OVERLAY_CONTROL"
        printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$(request_id "$line")"
        ;;
    *'"type":"control_response"'*)
        printf '%s\n' "$line" >> "$OVERLAY_CONTROL"
        ;;
    *'think first'*)
        printf '%s\n' "$line" >> "$OVERLAY_STDIN"
        printf '{"type":"stream_event","event":{"type":"message_start","message":{}}}\n'
        printf '{"type":"stream_event","event":{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}}\n'
        printf '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The user wants "}}}\n'
        sleep 0.2
        printf '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"a short answer."}}}\n'
        printf '{"type":"stream_event","event":{"type":"content_block_stop","index":0}}\n'
        printf '{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"The user wants a short answer.","signature":"x"}]},"session_id":"%s"}\n' "$session"
        printf '{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"Short answer."}]},"session_id":"%s"}\n' "$session"
        printf '{"type":"result","subtype":"success","is_error":false,"duration_ms":900,"session_id":"%s"}\n' "$session"
        ;;
    *'needs approval'*)
        printf '%s\n' "$line" >> "$OVERLAY_STDIN"
        printf '{"type":"system","subtype":"init","session_id":"%s","model":"claude-opus-5-5"}\n' "$session"
        printf '{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_fake_touch","name":"Bash","input":{"command":"touch made-by-overlay.txt"}}]},"session_id":"%s"}\n' "$session"
        printf '{"type":"control_request","request_id":"perm-1","request":{"subtype":"can_use_tool","tool_name":"Bash","display_name":"Bash","input":{"command":"touch made-by-overlay.txt","description":"Create a file"},"description":"Create a file"}}\n'
        IFS= read -r answer
        printf '%s\n' "$answer" >> "$OVERLAY_CONTROL"
        case "$answer" in
        *'"behavior":"allow"'*) ok=false; text="(Bash completed with no output)"; reply="Created it." ;;
        *) ok=true; text="The user denied this in the overlay."; reply="Not created: you denied it." ;;
        esac
        printf '{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_fake_touch","is_error":%s,"content":"%s"}]},"session_id":"%s"}\n' "$ok" "$text" "$session"
        printf '{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"%s"}]},"session_id":"%s"}\n' "$reply" "$session"
        printf '{"type":"result","subtype":"success","is_error":false,"duration_ms":1200,"session_id":"%s"}\n' "$session"
        ;;
    *)
        printf '%s\n' "$line" >> "$OVERLAY_STDIN"
        while IFS= read -r replay; do
            printf '%s\n' "$replay"
            sleep 0.01
        done < "$OVERLAY_REPLAY"
        ;;
    esac
    lifecycle "$id" completed
done
