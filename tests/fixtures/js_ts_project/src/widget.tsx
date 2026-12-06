import React from "react";
import DOMPurify from "dompurify";

export function Widget({ html }: { html: string }) {
  return <div>{DOMPurify.sanitize(html)}</div>;
}
