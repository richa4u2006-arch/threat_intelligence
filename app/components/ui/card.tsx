// shadcn/ui New York Card, adapted to CSS Modules. See LICENSE-shadcn.md.
import * as React from "react";
import styles from "./card.module.css";

function Card({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card"
      className={[styles["card"], className].filter(Boolean).join(" ")}
      {...props}
    />
  );
}

function CardHeader({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-header"
      className={[styles["card-header"], className].filter(Boolean).join(" ")}
      {...props}
    />
  );
}

function CardTitle({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-title"
      className={[styles["card-title"], className].filter(Boolean).join(" ")}
      {...props}
    />
  );
}

function CardDescription({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-description"
      className={[styles["card-description"], className]
        .filter(Boolean)
        .join(" ")}
      {...props}
    />
  );
}

function CardAction({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-action"
      className={[styles["card-action"], className].filter(Boolean).join(" ")}
      {...props}
    />
  );
}

function CardContent({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-content"
      className={[styles["card-content"], className].filter(Boolean).join(" ")}
      {...props}
    />
  );
}

function CardFooter({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card-footer"
      className={[styles["card-footer"], className].filter(Boolean).join(" ")}
      {...props}
    />
  );
}

export {
  Card,
  CardHeader,
  CardFooter,
  CardTitle,
  CardAction,
  CardDescription,
  CardContent,
};
