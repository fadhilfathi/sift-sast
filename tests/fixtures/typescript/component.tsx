// Fixture for TSX parsing using typescript/*.scm queries.

import React from "react";
import DOMPurify from "dompurify";

export function SafeGreeting({ name }: { name: string }) {
  const clean = DOMPurify.sanitize(name);
  return <div>{clean}</div>;
}

export const ArrowGreeting = ({ name }: { name: string }) => <span>{name}</span>;
