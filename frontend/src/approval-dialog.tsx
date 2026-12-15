import { ValidatedForm } from "./validated-form"
import { createRoot } from "react-dom/client"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { tr } from "./locale"

export function approvalPassword(path: string): Promise<string | undefined> {
  return new Promise((resolve) => {
    const host = document.createElement("div")
    document.body.append(host)
    const root = createRoot(host)
    function finish(password?: string) {
      root.unmount()
      host.remove()
      resolve(password)
    }

    root.render(
      <Dialog
        open
        onOpenChange={(open) => {
          if (!open) finish()
        }}
      >
        <DialogContent
          className="max-h-[94dvh] overflow-y-auto"
          onInteractOutside={(event) => event.preventDefault()}
        >
          <DialogHeader className="pe-8">
            <DialogTitle>
              {tr("Подтвердите действие паролем администратора")}
            </DialogTitle>
            <DialogDescription className="wrap-anywhere">
              <code>{path}</code>
            </DialogDescription>
          </DialogHeader>
          <ValidatedForm
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault()
              const password = new FormData(event.currentTarget).get("password")
              if (typeof password === "string") finish(password)
            }}
          >
            <Field>
              <FieldLabel htmlFor="netaro-approval-password">
                {tr("Пароль")}
              </FieldLabel>
              <Input
                id="netaro-approval-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
              />
            </Field>
            <DialogFooter>
              <DialogClose asChild>
                <Button type="button" variant="outline">
                  {tr("Отмена")}
                </Button>
              </DialogClose>
              <Button type="submit">{tr("Подтвердить")}</Button>
            </DialogFooter>
          </ValidatedForm>
        </DialogContent>
      </Dialog>
    )
  })
}
