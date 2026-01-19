import { Injectable } from '@nestjs/common';
import { User } from './user.entity';
import * as bcrypt from 'bcrypt';

@Injectable()
export class UsersService {
  private users: User[] = [];
  private idCounter = 1;

  async create(username: string, password: string): Promise<User> {
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = new User({
      id: this.idCounter++,
      username,
      password: hashedPassword,
      isTwoFactorEnabled: false,
    });
    this.users.push(user);
    return user;
  }

  async findByUsername(username: string): Promise<User | undefined> {
    return this.users.find(user => user.username === username);
  }

  async findById(id: number): Promise<User | undefined> {
    return this.users.find(user => user.id === id);
  }

  async setTwoFactorSecret(userId: number, secret: string): Promise<void> {
    const user = await this.findById(userId);
    if (user) {
      user.twoFactorSecret = secret;
    }
  }

  async enableTwoFactor(userId: number): Promise<void> {
    const user = await this.findById(userId);
    if (user) {
      user.isTwoFactorEnabled = true;
    }
  }

  async disableTwoFactor(userId: number): Promise<void> {
    const user = await this.findById(userId);
    if (user) {
      user.isTwoFactorEnabled = false;
      user.twoFactorSecret = undefined;
    }
  }
}