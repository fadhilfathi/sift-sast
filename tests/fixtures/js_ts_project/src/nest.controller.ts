import { Controller, Get } from "@nestjs/common";
import { runCommand } from "./server.js";

@Controller("items")
export class ItemsController {
  @Get(":id")
  getItem(id: string) {
    return runCommand(id);
  }
}
