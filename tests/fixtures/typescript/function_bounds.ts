// Fixture for typescript/function_bounds.scm. Line numbers are asserted exactly.

export function plain(x: number): number {
  return x + 1;
}

export const arrow = (x: string): string => x.trim();

export class UsersController {
  @UseGuards(AuthGuard)
  @Get(":id")
  findOne(id: string): string {
    return id;
  }
}

function outer(n: number): number {
  function inner(m: number): number {
    return m * 2;
  }
  return inner(n);
}
