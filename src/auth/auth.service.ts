import { Injectable } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { UsersService } from '../users/users.service';
import * as bcrypt from 'bcrypt';
import * as speakeasy from 'speakeasy';
import * as qrcode from 'qrcode';

@Injectable()
export class AuthService {
  constructor(
    private usersService: UsersService,
    private jwtService: JwtService,
  ) {}

  async validateUser(username: string, password: string): Promise<any> {
    const user = await this.usersService.findByUsername(username);
    if (user && await bcrypt.compare(password, user.password)) {
      const { password, ...result } = user;
      return result;
    }
    return null;
  }

  async login(user: any) {
    const payload = { username: user.username, sub: user.id };
    return {
      access_token: this.jwtService.sign(payload),
      requiresTwoFactor: user.isTwoFactorEnabled,
    };
  }

  async generate2FASecret(userId: number) {
    const user = await this.usersService.findById(userId);
    
    if (!user) {
      throw new Error('user not found');
    }
    
    const secret = speakeasy.generateSecret({
      name: `NestJS 2FA (${user.username})`,
      length: 20,
    });

    await this.usersService.setTwoFactorSecret(userId, secret.base32);

    const qrCodeUrl = await qrcode.toDataURL(secret.otpauth_url || '');

    return {
      secret: secret.base32,
      qrCode: qrCodeUrl,
    };
  }

  async verify2FAToken(userId: number, token: string): Promise<boolean> {
    const user = await this.usersService.findById(userId);
    
    if (!user || !user.twoFactorSecret) {
      return false;
    }

    return speakeasy.totp.verify({
      secret: user.twoFactorSecret,
      encoding: 'base32',
      token: token,
    });
  }

  async enable2FA(userId: number, token: string) {
    const isValid = await this.verify2FAToken(userId, token);
    
    if (isValid) {
      await this.usersService.enableTwoFactor(userId);
      return { message: '2FA muvaffaqiyatli yoqildi' };
    }
    
    throw new Error('wrong 2FA kode');
  }

  async disable2FA(userId: number) {
    await this.usersService.disableTwoFactor(userId);
    return { message: '2FA was deleted' };
  }
}